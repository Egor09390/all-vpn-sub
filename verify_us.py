import base64
import bisect
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import socket
import subprocess
import tempfile
import time
import urllib.parse

import requests

XRAY_BIN = os.environ.get("XRAY_BIN", "./xray")
SINGBOX_BIN = os.environ.get("SINGBOX_BIN", "./sing-box")
GEOIP_CSV = os.environ.get("GEOIP_CSV", "geolite2-country-ipv4.csv")
TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"

MAX_LIVE_XRAY = 1500
MAX_LIVE_SINGBOX = 400
TCP_TIMEOUT = 1.5
REQUEST_TIMEOUT = 4.5

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{42,44}={0,2}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")

VALID_FLOWS = {"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}
VALID_FPS = {
    "chrome", "firefox", "safari", "ios", "android", "edge",
    "360", "qq", "random", "randomized", "randomizednoalpn", "unsafe",
}

PROTO_PRIORITY = {
    "REALITY": 0,
    "HY2": 1,
    "TUIC": 2,
    "VLESS-TLS": 3,
    "TROJAN-TLS": 4,
}


def load_us_geoip(csv_path: str) -> tuple[list[int], list[int]]:
    starts, ends = [], []
    if not os.path.exists(csv_path):
        return starts, ends
    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            parts = line.strip().split(",")
            if len(parts) >= 3 and parts[2] == "US":
                try:
                    starts.append(int(ipaddress.IPv4Address(parts[0])))
                    ends.append(int(ipaddress.IPv4Address(parts[1])))
                except Exception:
                    continue
    pairs = sorted(zip(starts, ends))
    if not pairs:
        return [], []
    s_list, e_list = zip(*pairs)
    return list(s_list), list(e_list)


def is_us_ipv4(ip_str: str, starts: list[int], ends: list[int]) -> bool:
    if not starts:
        return True
    try:
        ip_int = int(ipaddress.IPv4Address(ip_str))
    except Exception:
        return False
    idx = bisect.bisect_right(starts, ip_int) - 1
    return idx >= 0 and starts[idx] <= ip_int <= ends[idx]


def get_runner_ip() -> str:
    try:
        r = requests.get(TRACE_URL, timeout=8)
        for line in r.text.splitlines():
            if line.startswith("ip="):
                return line.split("=", 1)[1].strip()
    except Exception:
        pass
    return ""


def parse_trace(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def tcp_ping(item: dict) -> tuple[dict, int] | None:
    ip = item.get("entry_ip")
    port = item.get("port")
    if not ip or not port:
        return None
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, int(port)), timeout=TCP_TIMEOUT):
            return item, int((time.monotonic() - t0) * 1000)
    except OSError:
        return None


def build_xray_outbound(uri: str, tag: str) -> dict | None:
    try:
        u = urllib.parse.urlsplit(uri)
        scheme = u.scheme.lower()
        host = u.hostname
        port = u.port
        if not host or not port or not (1 <= port <= 65535):
            return None
        user_info = urllib.parse.unquote(u.username or "").strip()
        if not user_info:
            return None
        qs = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        sec = qs.get("security", "").lower()
        if scheme == "trojan" and not sec:
            sec = "tls"
        if sec not in ("reality", "tls"):
            return None

        if qs.get("allowinsecure", "0").lower() in ("1", "true") or qs.get("insecure", "0").lower() in ("1", "true"):
            return None

        net = qs.get("type", "tcp").lower()
        if net in ("raw", ""):
            net = "tcp"
        if net == "splithttp":
            net = "xhttp"
        if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"):
            return None

        sni = (qs.get("sni", "") or qs.get("peer", "") or qs.get("host", "") or host).strip()
        if not sni or " " in sni:
            return None

        fp = (qs.get("fp", "") or "chrome").strip().lower()
        if fp not in VALID_FPS:
            fp = "chrome"

        alpn_raw = qs.get("alpn", "")
        alpn = [a.strip() for a in alpn_raw.split(",") if a.strip() in ("h2", "http/1.1", "h3")] if alpn_raw else None

        stream: dict = {"network": net, "security": sec}

        if sec == "reality":
            pbk = qs.get("pbk", "").strip()
            if not PBK_RE.match(pbk):
                return None
            # Проверяем что pbk декодируется в 32 байта
            try:
                raw_pbk = base64.urlsafe_b64decode(pbk + "=" * (-len(pbk) % 4))
                if len(raw_pbk) != 32:
                    return None
            except Exception:
                return None
            sid = qs.get("sid", "").strip()
            if not HEX_RE.match(sid) or len(sid) % 2 != 0:
                return None
            stream["realitySettings"] = {
                "serverName": sni,
                "fingerprint": fp,
                "publicKey": pbk,
                "shortId": sid,
                "spiderX": qs.get("spx", "") or "/",
            }
        else:
            tls_cfg: dict = {
                "serverName": sni,
                "allowInsecure": False,
                "fingerprint": fp,
            }
            if alpn:
                tls_cfg["alpn"] = alpn
            stream["tlsSettings"] = tls_cfg

        path = urllib.parse.unquote(qs.get("path", "") or "/")
        hdr_host = qs.get("host", "").strip()
        if net == "ws":
            ws_cfg: dict = {"path": path}
            if hdr_host:
                ws_cfg["headers"] = {"Host": hdr_host}
            stream["wsSettings"] = ws_cfg
        elif net == "grpc":
            sn = urllib.parse.unquote(qs.get("servicename", "") or qs.get("path", ""))
            stream["grpcSettings"] = {
                "serviceName": sn,
                "multiMode": qs.get("mode", "").lower() == "multi",
            }
        elif net == "xhttp":
            xh_mode = qs.get("mode", "").lower()
            if xh_mode not in ("auto", "packet-up", "stream-up", "stream-one"):
                xh_mode = "auto"
            xh_cfg: dict = {"path": path, "mode": xh_mode}
            if hdr_host:
                xh_cfg["host"] = hdr_host
            stream["xhttpSettings"] = xh_cfg
        elif net == "httpupgrade":
            hu_cfg: dict = {"path": path}
            if hdr_host:
                hu_cfg["host"] = hdr_host
            stream["httpupgradeSettings"] = hu_cfg

        if scheme == "vless":
            if not UUID_RE.match(user_info):
                return None
            enc = qs.get("encryption", "") or "none"
            if enc != "none":
                return None
            user_obj: dict = {"id": user_info, "encryption": "none"}
            flow = qs.get("flow", "").strip()
            if flow in VALID_FLOWS and flow and net == "tcp":
                user_obj["flow"] = flow
            elif flow and flow not in VALID_FLOWS:
                return None
            return {
                "tag": tag,
                "protocol": "vless",
                "settings": {"vnext": [{"address": host, "port": port, "users": [user_obj]}]},
                "streamSettings": stream,
            }
        elif scheme == "trojan":
            return {
                "tag": tag,
                "protocol": "trojan",
                "settings": {"servers": [{"address": host, "port": port, "password": user_info}]},
                "streamSettings": stream,
            }
    except Exception:
        return None
    return None


def build_singbox_outbound(uri: str, tag: str) -> dict | None:
    try:
        u = urllib.parse.urlsplit(uri)
        scheme = u.scheme.lower()
        host = u.hostname
        port = u.port
        if not host or not port or not (1 <= port <= 65535):
            return None
        qs = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        if qs.get("allowinsecure", "0").lower() in ("1", "true") or qs.get("insecure", "0").lower() in ("1", "true"):
            return None

        sni = (qs.get("sni", "") or qs.get("peer", "") or host).strip()
        if not sni or " " in sni:
            return None

        if scheme in ("hysteria2", "hy2"):
            auth = urllib.parse.unquote(u.username or "")
            if u.password:
                auth = f"{auth}:{urllib.parse.unquote(u.password)}"
            if not auth:
                return None
            out: dict = {
                "type": "hysteria2",
                "tag": tag,
                "server": host,
                "server_port": port,
                "password": auth,
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": False,
                },
            }
            obfs = qs.get("obfs", "").lower()
            obfs_pw = qs.get("obfs-password", "")
            if obfs == "salamander" and obfs_pw:
                out["obfs"] = {"type": "salamander", "password": obfs_pw}
            return out

        elif scheme == "tuic":
            uuid_str = urllib.parse.unquote(u.username or "").strip()
            password = urllib.parse.unquote(u.password or "")
            if not UUID_RE.match(uuid_str):
                return None
            cc = qs.get("congestion_control", "").lower()
            if cc not in ("cubic", "new_reno", "bbr"):
                cc = "bbr"
            return {
                "type": "tuic",
                "tag": tag,
                "server": host,
                "server_port": port,
                "uuid": uuid_str,
                "password": password,
                "congestion_control": cc,
                "tls": {
                    "enabled": True,
                    "server_name": sni,
                    "insecure": False,
                    "alpn": ["h3"],
                },
            }
    except Exception:
        return None
    return None


def wait_port(port: int, timeout: float = 2.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            time.sleep(0.04)
    return False


def test_single_port(item: dict, port: int, runner_ip: str, us_starts: list[int], us_ends: list[int]) -> dict | None:
    proxies = {
        "http": f"socks5h://127.0.0.1:{port}",
        "https": f"socks5h://127.0.0.1:{port}",
    }
    t0 = time.monotonic()
    try:
        r = requests.get(TRACE_URL, proxies=proxies, timeout=REQUEST_TIMEOUT)
        if r.status_code != 200:
            return None
        latency_ms = int((time.monotonic() - t0) * 1000)
        info = parse_trace(r.text)
        exit_ip = info.get("ip", "")
        loc = info.get("loc", "").upper()
        tls_ver = info.get("tls", "")
        if not exit_ip or exit_ip == runner_ip:
            return None
        if loc != "US":
            return None
        if not tls_ver.startswith("TLS"):
            return None
        try:
            ipaddress.IPv4Address(exit_ip)
            if not is_us_ipv4(exit_ip, us_starts, us_ends):
                return None
        except ipaddress.AddressValueError:
            pass

        result = dict(item)
        result["exit_ip"] = exit_ip
        result["colo"] = info.get("colo", "")
        result["latency_ms"] = latency_ms
        return result
    except Exception:
        return None


def run_batch(
    engine: str,
    batch: list[tuple[dict, dict]],
    base_port: int,
    runner_ip: str,
    us_starts: list[int],
    us_ends: list[int],
    depth: int = 0,
) -> list[dict]:
    if not batch:
        return []

    bin_path = XRAY_BIN if engine == "xray" else SINGBOX_BIN
    if not os.path.exists(bin_path):
        return []

    inbounds = []
    outbounds = []
    rules = []
    for idx, (_, out_obj) in enumerate(batch):
        port = base_port + idx
        in_tag = f"in_{idx}"
        out_copy = dict(out_obj)
        out_copy["tag"] = f"out_{idx}"
        outbounds.append(out_copy)
        if engine == "xray":
            inbounds.append({
                "tag": in_tag,
                "listen": "127.0.0.1",
                "port": port,
                "protocol": "socks",
                "settings": {"udp": True},
            })
            rules.append({"type": "field", "inboundTag": [in_tag], "outboundTag": f"out_{idx}"})
        else:
            inbounds.append({
                "type": "socks",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": port,
            })
            rules.append({"inbound": [in_tag], "action": "route", "outbound": f"out_{idx}"})

    if engine == "xray":
        cfg = {"log": {"loglevel": "none"}, "inbounds": inbounds, "outbounds": outbounds, "routing": {"rules": rules}}
    else:
        cfg = {"log": {"level": "fatal"}, "inbounds": inbounds, "outbounds": outbounds, "route": {"rules": rules}}

    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False, encoding="utf-8") as tf:
        json.dump(cfg, tf)
        cfg_path = tf.name

    proc = None
    try:
        proc = subprocess.Popen(
            [bin_path, "run", "-c", cfg_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
        )
        if not wait_port(base_port, timeout=2.2):
            err_msg = ""
            if proc.poll() is not None and proc.stderr:
                err_msg = proc.stderr.read()[:200].strip()
            proc.kill()
            proc.wait()
            if len(batch) <= 25 or depth >= 2:
                print(f"[{engine}] skip broken batch (size={len(batch)}): {err_msg}")
                return []
            mid = len(batch) // 2
            return (
                run_batch(engine, batch[:mid], base_port, runner_ip, us_starts, us_ends, depth + 1)
                + run_batch(engine, batch[mid:], base_port, runner_ip, us_starts, us_ends, depth + 1)
            )

        verified = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(batch), 150)) as pool:
            futs = [
                pool.submit(test_single_port, item, base_port + idx, runner_ip, us_starts, us_ends)
                for idx, (item, _) in enumerate(batch)
            ]
            for f in concurrent.futures.as_completed(futs):
                res = f.result()
                if res:
                    verified.append(res)
        return verified
    finally:
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=1.5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        try:
            os.remove(cfg_path)
        except OSError:
            pass


def retag_verified(uri: str, proto_badge: str, latency_ms: int, author: str, colo: str) -> str:
    core = uri.split("#", 1)[0]
    colo_part = f"-{colo}" if colo else ""
    label = f"🇺🇸 US{colo_part} | {proto_badge} | {latency_ms}ms | {author}"
    return f"{core}#{urllib.parse.quote(label)}"


def main():
    t_start = time.monotonic()
    if not os.path.exists("us_candidates.json"):
        print("us_candidates.json not found")
        return

    with open("us_candidates.json", "r", encoding="utf-8") as f:
        candidates: list[dict] = json.load(f)

    us_starts, us_ends = load_us_geoip(GEOIP_CSV)
    runner_ip = get_runner_ip()
    print(f"Runner IP: {runner_ip} | Total GeoIP-US RF candidates: {len(candidates)}")

    tcp_candidates = [c for c in candidates if c["uri"].startswith(("vless://", "trojan://"))]
    udp_candidates = [c for c in candidates if c["uri"].startswith(("hysteria2://", "hy2://", "tuic://"))]

    # Шаг 1: Быстрый TCP pre-check по всем TCP-кандидатам США (отсекает мёртвые порты за ~5-10 сек)
    tcp_alive: list[tuple[dict, int]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=300) as pool:
        for res in pool.map(tcp_ping, tcp_candidates):
            if res:
                tcp_alive.append(res)

    tcp_alive.sort(key=lambda x: (PROTO_PRIORITY.get(x[0]["proto"], 9), x[1]))
    print(f"TCP pre-check done in {time.monotonic() - t_start:.1f}s: {len(tcp_alive)}/{len(tcp_candidates)} TCP ports alive | UDP candidates: {len(udp_candidates)}")

    # Строим валидные outbound-конфиги
    xray_items: list[tuple[dict, dict]] = []
    for idx, (item, _) in enumerate(tcp_alive):
        if len(xray_items) >= MAX_LIVE_XRAY:
            break
        out = build_xray_outbound(item["uri"], f"out_{idx}")
        if out:
            xray_items.append((item, out))

    sb_items: list[tuple[dict, dict]] = []
    for idx, item in enumerate(udp_candidates):
        if len(sb_items) >= MAX_LIVE_SINGBOX:
            break
        out = build_singbox_outbound(item["uri"], f"out_{idx}")
        if out:
            sb_items.append((item, out))

    print(f"Valid configs to live-test -> xray: {len(xray_items)}, sing-box: {len(sb_items)}")

    live_results: list[dict] = []

    XRAY_BATCH = 150
    for i in range(0, len(xray_items), XRAY_BATCH):
        chunk = xray_items[i : i + XRAY_BATCH]
        res = run_batch("xray", chunk, 22000, runner_ip, us_starts, us_ends)
        live_results.extend(res)
        print(f"[xray] batch {i // XRAY_BATCH + 1}/{(len(xray_items) + XRAY_BATCH - 1) // XRAY_BATCH}: +{len(res)} live US (total={len(live_results)})")

    SB_BATCH = 100
    for i in range(0, len(sb_items), SB_BATCH):
        chunk = sb_items[i : i + SB_BATCH]
        res = run_batch("sing-box", chunk, 24000, runner_ip, us_starts, us_ends)
        live_results.extend(res)
        print(f"[sing-box] batch {i // SB_BATCH + 1}/{(len(sb_items) + SB_BATCH - 1) // SB_BATCH}: +{len(res)} live US (total={len(live_results)})")

    live_results.sort(key=lambda x: (PROTO_PRIORITY.get(x["proto"], 9), x["latency_ms"]))

    seen_core: set[str] = set()
    final_lines: list[str] = []
    proto_counts: dict[str, int] = {}
    author_counts: dict[str, int] = {}

    for item in live_results:
        core = item["uri"].split("#", 1)[0]
        if core in seen_core:
            continue
        seen_core.add(core)
        tagged = retag_verified(item["uri"], item["proto"], item["latency_ms"], item["author"], item.get("colo", ""))
        final_lines.append(tagged)
        proto_counts[item["proto"]] = proto_counts.get(item["proto"], 0) + 1
        author_counts[item["author"]] = author_counts.get(item["author"], 0) + 1

    profile_title = base64.b64encode("🇺🇸 US Only VPN (RF-Safe)".encode("utf-8")).decode("ascii")
    header = [
        f"#profile-title: base64:{profile_title}",
        "#profile-update-interval: 3",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000000; expire=0",
    ]
    out_text = "\n".join(header + final_lines) + "\n"
    for fname in ("us_only.txt", "us_rf_verified.txt"):
        with open(fname, "w", encoding="utf-8") as f:
            f.write(out_text)

    summary = {
        "total_geoip_us": len(candidates),
        "tcp_alive": len(tcp_alive),
        "live_tested": len(xray_items) + len(sb_items),
        "verified_us": len(final_lines),
        "by_proto": proto_counts,
        "by_author": dict(sorted(author_counts.items(), key=lambda kv: -kv[1])),
        "elapsed_sec": round(time.monotonic() - t_start, 1),
        "updated_utc": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    }
    with open("verify_summary.json", "w", encoding="utf-8") as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)

    if os.path.exists("README.md"):
        with open("README.md", "r", encoding="utf-8") as f:
            readme = f.read()
        proto_str = ", ".join(f"**{k}**: {v}" for k, v in sorted(proto_counts.items(), key=lambda kv: PROTO_PRIORITY.get(kv[0], 9)))
        block = (
            f"\n## Итоги живой проверки (только США, выходной IP = US, без allowInsecure)\n\n"
            f"- Кандидатов США (GeoIP=US + протоколы РФ): **{summary['total_geoip_us']}**\n"
            f"- Прошли быстрый TCP pre-check: **{summary['tcp_alive']}**\n"
            f"- Протестировано через Xray / sing-box: **{summary['live_tested']}**\n"
            f"- **Подтверждено живых US-серверов в подписке:** **{summary['verified_us']}**\n"
            f"- По протоколам: {proto_str or 'нет данных'}\n"
            f"- Авторов с живыми US-серверами: **{len(author_counts)}**\n"
            f"- Время проверки: **{summary['elapsed_sec']} сек**\n"
        )
        readme = readme.replace("<!-- VERIFY_STATS -->", block)
        with open("README.md", "w", encoding="utf-8") as f:
            f.write(readme)

    print("\nVERIFY SUMMARY:", json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
