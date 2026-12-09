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
GOOGLE_204_URL = "https://www.gstatic.com/generate_204"
AWS_IP_URL = "https://checkip.amazonaws.com"
IPIFY_URL = "https://api.ipify.org"
PAYLOAD_BYTES = 153600  # 150 KB реального HTTPS-трафика
PAYLOAD_URL = f"https://speed.cloudflare.com/__down?bytes={PAYLOAD_BYTES}"

MAX_LIVE_XRAY = 3500
MAX_LIVE_SINGBOX = 600
TCP_TIMEOUT = 1.5
STAGE1_TIMEOUT = 4.0
STAGE2_TIMEOUT = 4.5
DOWNLOAD_TIMEOUT = 5.5
MIN_SPEED_KBS = 50.0  # минимум 50 КБ/с на реальном скачивании 150 КБ

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{42,44}={0,2}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")

VALID_FLOWS = {"", "xtls-rprx-vision", "xtls-rprx-vision-udp443"}
VALID_FPS = {
    "chrome", "firefox", "safari", "ios", "android", "edge",
    "360", "qq", "random", "randomized", "randomizednoalpn",
}

PROTO_PRIORITY = {
    "REALITY-VISION": 0,
    "REALITY": 1,
    "HY2": 2,
    "TUIC": 3,
    "VLESS-TLS": 4,
    "TROJAN-TLS": 5,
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
            try:
                if len(base64.urlsafe_b64decode(pbk + "=" * (-len(pbk) % 4))) != 32:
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
            if (qs.get("encryption", "") or "none") != "none":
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


def wait_port(port: int, timeout: float = 2.2) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.15):
                return True
        except OSError:
            time.sleep(0.04)
    return False


def deep_verify_port(
    item: dict,
    port: int,
    runner_ip: str,
    us_starts: list[int],
    us_ends: list[int],
) -> tuple[str, dict | None]:
    """
    4-ступенчатая проверка реального VPN-туннеля:
    1) Cloudflare trace: TLS валиден, loc=US, exit_ip != runner_ip, GeoLite2=US
    2) Google generate_204: реальный HTTPS-туннель на не-Cloudflare сайт (отсекает CF-only фейки)
    3) AWS checkip (или ipify): независимый выходной IP тоже в US (отсекает сплит-роутинг и гео-утечки)
    4) Реальное скачивание 150 KB HTTPS-данных: отсекает "пинг есть, а трафик виснет/рвётся", меряет скорость
    """
    proxies = {
        "http": f"socks5h://127.0.0.1:{port}",
        "https": f"socks5h://127.0.0.1:{port}",
    }
    sess = requests.Session()
    sess.proxies = proxies

    try:
        # --- Этап 1: Cloudflare trace ---
        t0 = time.monotonic()
        r1 = sess.get(TRACE_URL, timeout=STAGE1_TIMEOUT)
        if r1.status_code != 200:
            return "fail_s1_http", None
        cf_ms = int((time.monotonic() - t0) * 1000)
        info = parse_trace(r1.text)
        exit_ip = info.get("ip", "")
        loc = info.get("loc", "").upper()
        tls_ver = info.get("tls", "")
        if not exit_ip or exit_ip == runner_ip:
            return "fail_s1_leak", None
        if loc != "US":
            return "fail_s1_non_us", None
        if not tls_ver.startswith("TLS"):
            return "fail_s1_tls", None
        try:
            ipaddress.IPv4Address(exit_ip)
            if not is_us_ipv4(exit_ip, us_starts, us_ends):
                return "fail_s1_geoip", None
        except ipaddress.AddressValueError:
            pass

        # --- Этап 2: Независимый HTTPS-туннель (Google 204) ---
        t_g = time.monotonic()
        r2 = sess.get(GOOGLE_204_URL, timeout=STAGE2_TIMEOUT)
        if r2.status_code != 204:
            return "fail_s2_google", None
        google_ms = int((time.monotonic() - t_g) * 1000)

        # --- Этап 3: Независимый выходной IP через AWS / ipify ---
        ext_ip = ""
        for ip_url in (AWS_IP_URL, IPIFY_URL):
            try:
                r3 = sess.get(ip_url, timeout=STAGE2_TIMEOUT)
                if r3.status_code == 200:
                    cand_ip = r3.text.strip().splitlines()[0].strip()
                    ipaddress.ip_address(cand_ip)
                    ext_ip = cand_ip
                    break
            except Exception:
                continue
        if not ext_ip or ext_ip == runner_ip:
            return "fail_s3_ext_ip", None
        try:
            ipaddress.IPv4Address(ext_ip)
            if not is_us_ipv4(ext_ip, us_starts, us_ends):
                return "fail_s3_ext_non_us", None
        except ipaddress.AddressValueError:
            pass

        # --- Этап 4: Реальная передача 150 KB данных + замер скорости ---
        t_dl = time.monotonic()
        r4 = sess.get(PAYLOAD_URL, timeout=DOWNLOAD_TIMEOUT)
        if r4.status_code != 200 or len(r4.content) < PAYLOAD_BYTES:
            return "fail_s4_payload", None
        dl_sec = max(time.monotonic() - t_dl, 0.01)
        speed_kbs = (len(r4.content) / 1024.0) / dl_sec
        if speed_kbs < MIN_SPEED_KBS:
            return "fail_s4_slow", None

        result = dict(item)
        result["exit_ip"] = ext_ip
        result["cf_ip"] = exit_ip
        result["colo"] = info.get("colo", "")
        result["latency_ms"] = google_ms
        result["cf_ms"] = cf_ms
        result["speed_kbs"] = round(speed_kbs, 1)
        return "ok", result
    except Exception:
        return "fail_exc", None
    finally:
        sess.close()


def run_batch(
    engine: str,
    batch: list[tuple[dict, dict]],
    base_port: int,
    runner_ip: str,
    us_starts: list[int],
    us_ends: list[int],
    stats: dict[str, int],
    depth: int = 0,
) -> list[dict]:
    if not batch:
        return []

    bin_path = XRAY_BIN if engine == "xray" else SINGBOX_BIN
    if not os.path.exists(bin_path):
        return []

    inbounds, outbounds, rules = [], [], []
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
                run_batch(engine, batch[:mid], base_port, runner_ip, us_starts, us_ends, stats, depth + 1)
                + run_batch(engine, batch[mid:], base_port, runner_ip, us_starts, us_ends, stats, depth + 1)
            )

        verified = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(batch), 150)) as pool:
            futs = [
                pool.submit(deep_verify_port, item, base_port + idx, runner_ip, us_starts, us_ends)
                for idx, (item, _) in enumerate(batch)
            ]
            for f in concurrent.futures.as_completed(futs):
                code, res = f.result()
                stats[code] = stats.get(code, 0) + 1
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


def format_speed(kbs: float) -> str:
    if kbs >= 1024:
        return f"{kbs / 1024:.1f}MB/s"
    return f"{int(kbs)}KB/s"


def retag_verified(item: dict) -> str:
    core = item["uri"].split("#", 1)[0]
    colo = f"-{item['colo']}" if item.get("colo") else ""
    spd = format_speed(item["speed_kbs"])
    proto = item["proto"].replace("REALITY-VISION", "REALITY")
    sni_short = item.get("sni", "").removeprefix("www.")
    label = f"🇺🇸 US{colo} | {proto} | {spd} | {item['latency_ms']}ms | {sni_short} | {item['author']}"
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
    print(f"Runner IP: {runner_ip} | Unique physical US candidates: {len(candidates)}")

    tcp_candidates = [c for c in candidates if c["uri"].startswith(("vless://", "trojan://"))]
    udp_candidates = [c for c in candidates if c["uri"].startswith(("hysteria2://", "hy2://", "tuic://"))]

    # Быстрый TCP pre-check по всем уникальным US-серверам
    tcp_alive: list[tuple[dict, int]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=300) as pool:
        for res in pool.map(tcp_ping, tcp_candidates):
            if res:
                tcp_alive.append(res)

    tcp_alive.sort(key=lambda x: (PROTO_PRIORITY.get(x[0]["proto"], 9), x[1]))
    print(f"TCP pre-check ({time.monotonic() - t_start:.1f}s): {len(tcp_alive)}/{len(tcp_candidates)} alive | UDP: {len(udp_candidates)}")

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

    print(f"Deep 4-stage testing -> xray: {len(xray_items)}, sing-box: {len(sb_items)}")

    live_results: list[dict] = []
    stage_stats: dict[str, int] = {}

    XRAY_BATCH = 150
    for i in range(0, len(xray_items), XRAY_BATCH):
        chunk = xray_items[i : i + XRAY_BATCH]
        res = run_batch("xray", chunk, 22000, runner_ip, us_starts, us_ends, stage_stats)
        live_results.extend(res)
        print(f"[xray] batch {i // XRAY_BATCH + 1}/{(len(xray_items) + XRAY_BATCH - 1) // XRAY_BATCH}: +{len(res)} deep-ok (total={len(live_results)})")

    SB_BATCH = 100
    for i in range(0, len(sb_items), SB_BATCH):
        chunk = sb_items[i : i + SB_BATCH]
        res = run_batch("sing-box", chunk, 24000, runner_ip, us_starts, us_ends, stage_stats)
        live_results.extend(res)
        print(f"[sing-box] batch {i // SB_BATCH + 1}/{(len(sb_items) + SB_BATCH - 1) // SB_BATCH}: +{len(res)} deep-ok (total={len(live_results)})")

    # Сортируем: приоритет протокола -> скорость скачивания (выше лучше) -> задержка (ниже лучше)
    live_results.sort(key=lambda x: (PROTO_PRIORITY.get(x["proto"], 9), -x["speed_kbs"], x["latency_ms"]))

    # Финальная дедупликация по реальному выходному IP (1 лучший сервер на каждый физический US exit IP!)
    best_by_exit_ip: dict[str, dict] = {}
    for item in live_results:
        eip = item["exit_ip"]
        if eip not in best_by_exit_ip:
            best_by_exit_ip[eip] = item

    unique_verified = list(best_by_exit_ip.values())
    unique_verified.sort(key=lambda x: (PROTO_PRIORITY.get(x["proto"], 9), -x["speed_kbs"], x["latency_ms"]))

    final_lines: list[str] = []
    proto_counts: dict[str, int] = {}
    author_counts: dict[str, int] = {}

    for item in unique_verified:
        final_lines.append(retag_verified(item))
        proto_counts[item["proto"]] = proto_counts.get(item["proto"], 0) + 1
        author_counts[item["author"]] = author_counts.get(item["author"], 0) + 1

    profile_title = base64.b64encode("🇺🇸 US Deep-Verified VPN (145 Authors)".encode("utf-8")).decode("ascii")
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
        "unique_physical_us_candidates": len(candidates),
        "tcp_alive": len(tcp_alive),
        "live_tested": len(xray_items) + len(sb_items),
        "passed_all_4_stages_raw": len(live_results),
        "unique_exit_ip_verified_us": len(final_lines),
        "stage_breakdown": stage_stats,
        "by_proto": proto_counts,
        "by_author": dict(sorted(author_counts.items(), key=lambda kv: -kv[1])),
        "top_5_sample": [
            {
                "proto": x["proto"],
                "entry": f"{x['entry_ip']}:{x['port']}",
                "exit_ip": x["exit_ip"],
                "colo": x["colo"],
                "sni": x["sni"],
                "speed_kbs": x["speed_kbs"],
                "google_ms": x["latency_ms"],
                "author": x["author"],
            }
            for x in unique_verified[:10]
        ],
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
            f"\n## Итоги 4-ступенчатой проверки реального VPN-туннеля США\n\n"
            f"- Уникальных физических US-серверов (чистый SNI, без дублей IP:port): **{summary['unique_physical_us_candidates']}**\n"
            f"- Живых по TCP: **{summary['tcp_alive']}** (протестировано через Xray/sing-box: **{summary['live_tested']}**)\n"
            f"- Прошли все 4 проверки (Cloudflare US + Google HTTPS 204 + AWS IP=US + скачивание 150 КБ >= 50 КБ/с): **{summary['passed_all_4_stages_raw']}**\n"
            f"- **Уникальных US-серверов в `us_only.txt` (1 лучший на каждый exit IP):** **{summary['unique_exit_ip_verified_us']}**\n"
            f"- По протоколам: {proto_str or 'нет данных'}\n"
            f"- Авторов с рабочими серверами: **{len(author_counts)}**\n"
            f"- Время прогона: **{summary['elapsed_sec']} сек**\n"
        )
        readme = readme.replace("<!-- VERIFY_STATS -->", block)
        with open("README.md", "w", encoding="utf-8") as f:
            f.write(readme)

    print("\nVERIFY SUMMARY:", json.dumps(summary, ensure_ascii=False))


if __name__ == "__main__":
    main()
