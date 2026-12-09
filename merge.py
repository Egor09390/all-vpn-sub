import base64
import bisect
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import socket
import urllib.error
import urllib.parse
import urllib.request

GEOIP_CSV = os.environ.get("GEOIP_CSV", "geolite2-country-ipv4.csv")
SOURCES_FILE = "sources.json"

PROTOCOLS = (
    "vless://",
    "trojan://",
    "hy2://",
    "hysteria2://",
    "tuic://",
)

BAD_TLDS = (".ru", ".su", ".by", ".ir", ".cn", ".kp", ".local", ".lan", ".internal", ".onion")

# Домены/SNI, которые ТСПУ в РФ активно блокирует или режет (ломают Reality/TLS рукопожатие из РФ)
BLOCKED_SNI_DOMAINS = {
    "cloudflare.com", "cloudflare-dns.com", "cloudflareclient.com", "workers.dev", "pages.dev",
    "youtube.com", "youtu.be", "googlevideo.com", "ytimg.com",
    "instagram.com", "facebook.com", "fbcdn.net", "meta.com",
    "twitter.com", "x.com", "twimg.com",
    "discord.com", "discord.gg", "discordapp.com",
    "telegram.org", "t.me", "whatsapp.com", "signal.org", "viber.com",
    "openai.com", "chatgpt.com", "claude.ai", "anthropic.com",
    "bbc.com", "bbc.co.uk", "meduza.io", "dw.com", "svoboda.org",
    "rutracker.org", "torproject.org", "proton.me", "protonvpn.com",
    "linkedin.com", "soundcloud.com", "patreon.com", "medium.com",
    "pornhub.com", "xvideos.com",
}

BLOCKED_SNI_SUBSTRINGS = ("rkn", "fuck", "telegram", "v2ray", "vpn", "proxy", "free", "channel", "bot")

# Cloudflare CDN IPv4 ranges (в РФ часто режутся ТСПУ и не являются прямыми US VPS для Reality)
CF_CIDRS = [
    ipaddress.ip_network(c) for c in (
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22",
        "141.101.64.0/18", "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20",
        "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    )
]

FQDN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
PBK_RE = re.compile(r"^[A-Za-z0-9_-]{42,44}={0,2}$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{0,16}$")

SKIP_EXTS = {
    ".py", ".js", ".ts", ".mjs", ".go", ".java", ".c", ".cpp", ".h", ".rs", ".rb", ".php",
    ".sh", ".bat", ".ps1", ".yml", ".yaml", ".json", ".toml", ".xml", ".html", ".htm",
    ".css", ".scss", ".md", ".markdown", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe",
    ".apk", ".dmg", ".deb", ".rpm", ".lock", ".csv", ".log", ".ini", ".cfg", ".env",
    ".gitignore", ".gitattributes", ".editorconfig", ".ttf", ".woff", ".woff2", ".otf",
    ".eot", ".icns", ".dat", ".mmdb", ".hc", ".pyc", ".service", ".timer", ".bak",
}

SKIP_DIR_PARTS = {
    ".github", ".git", "qr-codes", "qrcode", "tor-bridges", "assets",
    "images", "img", "docs", "scripts", "src", "node_modules", "popup",
    "fragment", "clash", "sing-box", "singbox", "mihomo", "archives",
    "history", "screenshots", "deploy", "sub-checker", "__pycache__",
}

PROTO_PRIORITY = {
    "REALITY-VISION": 0,
    "REALITY": 1,
    "HY2": 2,
    "TUIC": 3,
    "VLESS-TLS": 4,
    "TROJAN-TLS": 5,
}

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")


def http_get(url: str, is_api: bool = False, timeout: int = 18) -> bytes | None:
    headers = {"User-Agent": "v2ray-us-merger/4.0"}
    if is_api and GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception:
        return None


def is_cloudflare_ip(ip_str: str) -> bool:
    try:
        ip_obj = ipaddress.IPv4Address(ip_str)
        return any(ip_obj in net for net in CF_CIDRS)
    except Exception:
        return False


def is_clean_rf_sni(sni: str) -> bool:
    sni = sni.strip().lower().rstrip(".")
    if not sni or len(sni) > 120:
        return False
    # Не должен быть IP-адресом
    try:
        ipaddress.ip_address(sni)
        return False
    except ValueError:
        pass
    if not FQDN_RE.match(sni):
        return False
    tld = sni.rsplit(".", 1)[-1]
    if len(tld) < 2 or len(tld) > 10 or tld.isdigit():
        return False
    if any(sni.endswith(bad) for bad in BAD_TLDS):
        return False
    if any(sub in sni for sub in BLOCKED_SNI_SUBSTRINGS):
        return False
    for blocked in BLOCKED_SNI_DOMAINS:
        if sni == blocked or sni.endswith("." + blocked):
            return False
    return True


def should_fetch(path: str, size: int) -> bool:
    if size <= 100 or size > 15_000_000:
        return False
    lower = path.lower()
    parts = lower.split("/")
    if any(p in SKIP_DIR_PARTS for p in parts[:-1]):
        return False
    name = parts[-1]
    if name in {
        "license", "license.txt", "readme", "dockerfile", "makefile", "cname",
        "requirements.txt", "requirements-dev.txt", "robots.txt", "ofl.txt",
        "brokensource.txt", "badchannels.txt", "sources.txt", "urls.txt",
        "sni_ru.txt", "sitemap.txt", "llms.txt", "abpwhite.txt",
    }:
        return False
    _, ext = os.path.splitext(name)
    if ext in SKIP_EXTS:
        return False
    return True


def try_decode_base64(text: str) -> str | None:
    non_comment_lines = [
        ln.strip() for ln in text.splitlines()
        if ln.strip() and not ln.strip().startswith("#") and not ln.strip().startswith("//")
    ]
    cleaned = "".join(non_comment_lines)
    if len(cleaned) < 16:
        return None
    pad = "=" * (-len(cleaned) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(cleaned + pad).decode("utf-8", errors="ignore")
            if "://" in decoded:
                return decoded
        except Exception:
            continue
    return None


def extract_configs(raw_bytes: bytes) -> list[str]:
    text = raw_bytes.decode("utf-8", errors="ignore")
    if "://" not in text:
        decoded = try_decode_base64(text)
        if not decoded:
            return []
        text = decoded

    found = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        if line.startswith(PROTOCOLS):
            core = line.split("#", 1)[0]
            if " " in core or "\t" in core:
                continue
            found.append(core)
    return found


def parse_and_sanitize(uri: str) -> dict | None:
    """
    Валидирует конфиг под РФ (без allowInsecure, без блокируемых ТСПУ SNI)
    и пересобирает чистый канонический URI без рекламного мусора в query-параметрах.
    """
    try:
        u = urllib.parse.urlsplit(uri)
        scheme = u.scheme.lower()
        if scheme not in ("vless", "trojan", "hysteria2", "hy2", "tuic"):
            return None
        host = (u.hostname or "").strip().lower()
        port = u.port
        if not host or not port or not (1 <= port <= 65535):
            return None

        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
                return None
        except ValueError:
            if any(host.endswith(tld) for tld in BAD_TLDS):
                return None

        qs = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        if qs.get("allowinsecure", "0").lower() in ("1", "true") or qs.get("insecure", "0").lower() in ("1", "true"):
            return None

        sni = (qs.get("sni", "") or qs.get("peer", "") or qs.get("host", "") or host).strip().lower()
        if not is_clean_rf_sni(sni):
            return None

        fp = (qs.get("fp", "") or "chrome").strip().lower()
        if fp not in {"chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"}:
            fp = "chrome"

        # Штраф за рекламный спам в параметрах (для выбора лучшей копии одного сервера)
        raw_q_lower = u.query.lower()
        spam_score = 1 if any(w in raw_q_lower for w in ("telegram", "join", "t.me", "@", "---")) else 0

        if scheme == "vless":
            user_id = urllib.parse.unquote(u.username or "").strip()
            if not UUID_RE.match(user_id):
                return None
            enc = (qs.get("encryption", "") or "none").strip().lower()
            if enc != "none":
                return None
            sec = qs.get("security", "").lower()
            net = (qs.get("type", "tcp") or "tcp").lower()
            if net == "raw":
                net = "tcp"
            elif net == "splithttp":
                net = "xhttp"
            if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"):
                return None

            params: list[tuple[str, str]] = [("encryption", "none"), ("security", sec), ("type", net), ("sni", sni), ("fp", fp)]
            flow = qs.get("flow", "").strip()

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
                params.append(("pbk", pbk))
                if sid:
                    params.append(("sid", sid))
                spx = qs.get("spx", "").strip()
                if spx and len(spx) <= 48 and not any(w in spx.lower() for w in ("telegram", "join", "---", "http")):
                    params.append(("spx", spx))
                if flow in ("xtls-rprx-vision", "xtls-rprx-vision-udp443") and net == "tcp":
                    params.append(("flow", flow))
                    proto = "REALITY-VISION"
                elif flow:
                    return None
                else:
                    proto = "REALITY"
            elif sec == "tls":
                alpn = qs.get("alpn", "").strip()
                if alpn:
                    valid_alpn = [a.strip() for a in alpn.split(",") if a.strip() in ("h2", "http/1.1")]
                    if valid_alpn:
                        params.append(("alpn", ",".join(valid_alpn)))
                if flow in ("xtls-rprx-vision", "xtls-rprx-vision-udp443") and net == "tcp":
                    params.append(("flow", flow))
                elif flow:
                    return None
                proto = "VLESS-TLS"
            else:
                return None

            if net == "tcp":
                params.append(("headerType", "none"))
            elif net in ("ws", "xhttp", "httpupgrade"):
                path = urllib.parse.unquote(qs.get("path", "") or "/")
                params.append(("path", path))
                hdr_host = qs.get("host", "").strip()
                if hdr_host and not any(w in hdr_host.lower() for w in ("telegram", "---", "join")):
                    params.append(("host", hdr_host))
                if net == "xhttp":
                    mode = qs.get("mode", "").lower()
                    if mode in ("auto", "packet-up", "stream-up", "stream-one"):
                        params.append(("mode", mode))
            elif net == "grpc":
                sn = urllib.parse.unquote(qs.get("servicename", "") or qs.get("path", ""))
                params.append(("serviceName", sn))
                if qs.get("mode", "").lower() == "multi":
                    params.append(("mode", "multi"))

            clean_uri = f"vless://{user_id}@{host}:{port}?{urllib.parse.urlencode(params)}"
            return {"uri": clean_uri, "scheme": "vless", "proto": proto, "host": host, "port": port, "sni": sni, "spam": spam_score}

        elif scheme == "trojan":
            pw = urllib.parse.unquote(u.username or "").strip()
            if not pw or len(pw) > 128:
                return None
            sec = (qs.get("security", "tls") or "tls").lower()
            if sec != "tls":
                return None
            net = (qs.get("type", "tcp") or "tcp").lower()
            if net == "raw":
                net = "tcp"
            if net not in ("tcp", "ws", "grpc", "xhttp", "httpupgrade"):
                return None
            params = [("security", "tls"), ("type", net), ("sni", sni), ("fp", fp)]
            if net in ("ws", "xhttp", "httpupgrade"):
                params.append(("path", urllib.parse.unquote(qs.get("path", "") or "/")))
                hdr_host = qs.get("host", "").strip()
                if hdr_host and not any(w in hdr_host.lower() for w in ("telegram", "---")):
                    params.append(("host", hdr_host))
            elif net == "grpc":
                params.append(("serviceName", urllib.parse.unquote(qs.get("servicename", "") or qs.get("path", ""))))
            clean_uri = f"trojan://{urllib.parse.quote(pw, safe='')}@{host}:{port}?{urllib.parse.urlencode(params)}"
            return {"uri": clean_uri, "scheme": "trojan", "proto": "TROJAN-TLS", "host": host, "port": port, "sni": sni, "spam": spam_score}

        elif scheme in ("hysteria2", "hy2"):
            auth = urllib.parse.unquote(u.username or "").strip()
            if u.password:
                auth = f"{auth}:{urllib.parse.unquote(u.password)}"
            if not auth:
                return None
            params = [("sni", sni)]
            obfs = qs.get("obfs", "").lower()
            obfs_pw = qs.get("obfs-password", "").strip()
            if obfs == "salamander" and obfs_pw:
                params.append(("obfs", "salamander"))
                params.append(("obfs-password", obfs_pw))
            clean_uri = f"hysteria2://{urllib.parse.quote(auth, safe=':')}@{host}:{port}?{urllib.parse.urlencode(params)}"
            return {"uri": clean_uri, "scheme": "hy2", "proto": "HY2", "host": host, "port": port, "sni": sni, "spam": spam_score}

        elif scheme == "tuic":
            uid = urllib.parse.unquote(u.username or "").strip()
            pw = urllib.parse.unquote(u.password or "")
            if not UUID_RE.match(uid):
                return None
            cc = qs.get("congestion_control", "").lower()
            if cc not in ("cubic", "new_reno", "bbr"):
                cc = "bbr"
            params = [("sni", sni), ("congestion_control", cc), ("alpn", "h3")]
            clean_uri = f"tuic://{uid}:{urllib.parse.quote(pw, safe='')}@{host}:{port}?{urllib.parse.urlencode(params)}"
            return {"uri": clean_uri, "scheme": "tuic", "proto": "TUIC", "host": host, "port": port, "sni": sni, "spam": spam_score}

    except Exception:
        return None
    return None


def load_us_geoip(csv_path: str) -> tuple[list[int], list[int]]:
    starts, ends = [], []
    if not os.path.exists(csv_path):
        print(f"[WARN] GeoIP CSV not found at {csv_path}")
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
    try:
        ip_int = int(ipaddress.IPv4Address(ip_str))
    except Exception:
        return False
    idx = bisect.bisect_right(starts, ip_int) - 1
    return idx >= 0 and starts[idx] <= ip_int <= ends[idx]


def resolve_host_ipv4(host: str) -> str | None:
    try:
        ipaddress.IPv4Address(host)
        return host
    except ValueError:
        pass
    try:
        ipaddress.IPv6Address(host)
        return None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        if infos:
            return infos[0][4][0]
    except Exception:
        pass
    return None


def process_repo(item: list[str]) -> tuple[str, str, int, list[str], str]:
    label, repo = item[0], item[1]
    if repo.lower() == "mehdirzfx/v2ray-sub":
        return label, repo, 0, [], "skip_meta"
    meta_raw = http_get(f"https://api.github.com/repos/{repo}", is_api=True)
    if not meta_raw:
        return label, repo, 0, [], "err"

    branch = json.loads(meta_raw).get("default_branch", "main")
    tree_raw = http_get(
        f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1",
        is_api=True,
    )
    if not tree_raw:
        return label, repo, 0, [], "tree_err"

    tree = json.loads(tree_raw).get("tree", [])
    urls = [
        f"https://raw.githubusercontent.com/{repo}/{branch}/{urllib.parse.quote(x['path'])}"
        for x in tree
        if x.get("type") == "blob" and should_fetch(x["path"], x.get("size", 0))
    ]
    # Ограничиваем огромные архивные репо (напр. 300+ файлов), беря самые свежие/основные
    if len(urls) > 60:
        urls = urls[:60]

    configs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as pool:
        for raw_bytes in pool.map(http_get, urls):
            if raw_bytes:
                configs.extend(extract_configs(raw_bytes))

    return label, repo, len(urls), configs, "ok"


def main():
    socket.setdefaulttimeout(2.0)
    with open(SOURCES_FILE, "r", encoding="utf-8") as f:
        repos: list[list[str]] = json.load(f)

    us_starts, us_ends = load_us_geoip(GEOIP_CSV)
    print(f"Loaded {len(repos)} sources and {len(us_starts)} US GeoIP ranges")

    # Параллельно собираем все 145+ репозиториев
    raw_by_repo: list[tuple[str, str, int, list[str], str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        for res in pool.map(process_repo, repos):
            raw_by_repo.append(res)

    parsed_items: list[dict] = []
    seen_uri: set[str] = set()
    repo_stats: dict[str, dict] = {}
    total_raw = 0

    for label, repo, fcnt, raw_cfgs, status in raw_by_repo:
        total_raw += len(raw_cfgs)
        rf_clean = 0
        for raw_uri in raw_cfgs:
            parsed = parse_and_sanitize(raw_uri)
            if not parsed:
                continue
            if parsed["uri"] in seen_uri:
                continue
            seen_uri.add(parsed["uri"])
            parsed["author"] = label
            parsed["repo"] = repo
            parsed_items.append(parsed)
            rf_clean += 1
        repo_stats[repo] = {
            "author": label,
            "repo": repo,
            "status": status,
            "files": fcnt,
            "raw": len(raw_cfgs),
            "rf_clean": rf_clean,
            "us_unique": 0,
        }

    print(f"Total raw lines: {total_raw} | Clean RF-safe unique URIs: {len(parsed_items)}")

    # Резолвим хосты в IPv4
    unique_hosts = list({c["host"] for c in parsed_items})
    print(f"Resolving {len(unique_hosts)} unique hosts...")
    host_ip_map: dict[str, str | None] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=180) as pool:
        futs = {pool.submit(resolve_host_ipv4, h): h for h in unique_hosts}
        for f in concurrent.futures.as_completed(futs):
            h = futs[f]
            try:
                host_ip_map[h] = f.result()
            except Exception:
                host_ip_map[h] = None

    # Строгая дедупликация по физическому серверу (scheme, entry_ip, port) + отбор ТОЛЬКО США без Cloudflare CDN!
    best_by_endpoint: dict[tuple[str, str, int], dict] = {}
    for c in parsed_items:
        ip_str = host_ip_map.get(c["host"])
        if not ip_str:
            continue
        if not is_us_ipv4(ip_str, us_starts, us_ends):
            continue
        if is_cloudflare_ip(ip_str):
            continue
        c["entry_ip"] = ip_str
        ep_key = (c["scheme"], ip_str, c["port"])
        prev = best_by_endpoint.get(ep_key)
        if not prev:
            best_by_endpoint[ep_key] = c
        else:
            # Оставляем лучший конфиг для этого IP:port (приоритет протокола, затем без спама)
            c_rank = (PROTO_PRIORITY.get(c["proto"], 9), c["spam"])
            p_rank = (PROTO_PRIORITY.get(prev["proto"], 9), prev["spam"])
            if c_rank < p_rank:
                best_by_endpoint[ep_key] = c

    us_candidates = list(best_by_endpoint.values())
    us_candidates.sort(key=lambda x: (PROTO_PRIORITY.get(x["proto"], 9), x["spam"]))

    for c in us_candidates:
        repo_stats[c["repo"]]["us_unique"] += 1

    print(f"STRICT UNIQUE PHYSICAL US SERVERS (RF-safe, clean SNI, non-CF): {len(us_candidates)}")

    with open("us_candidates.json", "w", encoding="utf-8") as f:
        json.dump(us_candidates, f, ensure_ascii=False)

    # Сохраняем полный уникальный US-пул (без дублей IP:порт)
    us_all_title = base64.b64encode("🇺🇸 US Unique RF-Safe (All)".encode("utf-8")).decode("ascii")
    us_all_header = [
        f"#profile-title: base64:{us_all_title}",
        "#profile-update-interval: 3",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000000; expire=0",
    ]
    us_all_lines = [
        f"{c['uri']}#{urllib.parse.quote('🇺🇸 US | ' + c['proto'] + ' | ' + c['sni'] + ' | ' + c['author'])}"
        for c in us_candidates
    ]
    with open("us_rf_all.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(us_all_header + us_all_lines) + "\n")

    active_sources = sum(1 for st in repo_stats.values() if st["rf_clean"] > 0)
    us_sources = sum(1 for st in repo_stats.values() if st["us_unique"] > 0)
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    top_rows = sorted(repo_stats.values(), key=lambda x: (-x["us_unique"], -x["rf_clean"]))[:40]
    lines = [
        "# 🇺🇸 US-Only Deep-Verified VPN Subscription (145 Authors, RF-Safe)",
        "",
        f"Последнее обновление: **{now_utc}**",
        f"Просканировано источников: **{len(repos)}** (активных: **{active_sources}**, с уникальными US-серверами: **{us_sources}**)",
        f"Уникальных физических US-серверов (чистый SNI, без дублей IP:port и без Cloudflare CDN): **{len(us_candidates)}**",
        "",
        "## Главная ссылка для v2rayNG (реально проверенный VPN-туннель США)",
        "",
        "```",
        "https://raw.githubusercontent.com/Egor09390/all-vpn-sub/main/us_only.txt",
        "```",
        "Зеркало jsDelivr:",
        "```",
        "https://cdn.jsdelivr.net/gh/Egor09390/all-vpn-sub@main/us_only.txt",
        "```",
        "",
        "<!-- VERIFY_STATS -->",
        "",
        "## Топ-40 источников по уникальным физическим US-серверам",
        "",
        "| Автор | Репозиторий | Статус | Чистых RF-строк | Уникальных US (IP:port) |",
        "|---|---|---|---:|---:|",
    ]
    for st in top_rows:
        lines.append(f"| {st['author']} | `{st['repo']}` | {st['status']} | {st['rf_clean']} | {st['us_unique']} |")

    with open("README.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
