import base64
import bisect
import concurrent.futures
import datetime
import ipaddress
import json
import os
import socket
import urllib.error
import urllib.parse
import urllib.request

# 0 = 100% конфигов каждого автора без искусственных лимитов
MAX_PER_AUTHOR = 0
# Безопасный лимит размера all_configs.txt для GitHub (жёсткий предел GitHub — 100 МБ)
MAX_ALL_FILE_BYTES = 85 * 1024 * 1024

GEOIP_CSV = os.environ.get("GEOIP_CSV", "geolite2-country-ipv4.csv")

REPOS = [
    # --- Исходные 17 авторов ---
    ("igareck", "igareck/vpn-configs-for-russia"),
    ("FLAT447", "FLAT447/v2ray-lists"),
    ("nikita29a", "nikita29a/FreeProxyList"),
    ("kort0881", "kort0881/vpn-vless-configs-russia"),
    ("aneek0", "aneek0/goida-vpn-configs"),
    ("Au1rxx", "Au1rxx/free-vpn-subscriptions"),
    ("barry-far", "barry-far/V2ray-Config"),
    ("Epodonios", "Epodonios/v2ray-configs"),
    ("ALIILAPRO", "ALIILAPRO/v2rayNG-Config"),
    ("0xRadikal", "0xRadikal/Free-v2ray-Configs"),
    ("Alirewa", "Alirewa/V2ray-Configs"),
    ("10ium", "10ium/V2Hub3"),
    ("itsyebekhe", "itsyebekhe/PSG"),
    ("4n0nymou3", "4n0nymou3/multi-proxy-config-fetcher"),
    ("MatinGhanbari", "MatinGhanbari/v2ray-configs"),
    ("MahsaFreeConfig", "mahsanet/MahsaFreeConfig"),
    ("mehdirzfx", "mehdirzfx/v2ray-sub"),
    # --- Новые проверенные авторы под РФ / обход DPI ---
    ("Maskkost93", "Maskkost93/kizyak-vpn-4.0"),
    ("wlunlocker", "wlunlocker/vpn-configs"),
    ("FlareFeed", "svinakraft-maker/FlareFeed"),
    ("PulseProxy", "pie-with-jam/PulseProxy"),
    ("DarkRoyalty", "DarkRoyalty/shnajder-vpn-configs"),
    ("HotDrify", "HotDrify/drifyconfigs"),
    ("Andrejewild", "Andrejewild/happ-v2rayng-configs"),
    ("lm705-vair", "lm705/vair"),
    # --- Новые крупные активные агрегаторы и US-коллекции ---
    ("AmirVoid12", "AmirVoid12/Free-Configs"),
    ("Mokafela", "Mokafela/Config-Finder"),
    ("Pawdroid", "Pawdroid/Free-servers"),
    ("roosterkid", "roosterkid/openproxylist"),
    ("zhuhaiuk", "zhuhaiuk/free-nodes"),
    ("F0rc3Run", "F0rc3Run/F0rc3Run"),
    ("Surfboardv2ray", "Surfboardv2ray/TGParse"),
    ("OpenRay", "sakha1370/OpenRay"),
    ("Argh94", "Argh94/Proxy-List"),
    ("miladtahanian", "miladtahanian/V2RayCFGDumper"),
    ("MhdiTaheri", "MhdiTaheri/V2rayCollector_Py"),
    ("iboxz", "iboxz/free-v2ray-collector"),
    ("wuqb2i4f", "wuqb2i4f/xray-config-toolkit"),
    ("Firmfox", "Firmfox/Proxify"),
    ("MahanKenway", "MahanKenway/Freedom-V2Ray"),
    ("MohammadBahemmat", "MohammadBahemmat/V2ray-Collector"),
    ("mohamadfg-dev", "mohamadfg-dev/telegram-v2ray-configs-collector"),
    ("morpheusadam", "morpheusadam/v2ray-config"),
    ("pog7x", "pog7x/vpn-configs"),
    ("liMilCo", "liMilCo/v2r"),
    ("Kolandone", "Kolandone/v2raycollector"),
    ("R3ZARAHIMI", "R3ZARAHIMI/tg-v2ray-configs-every2h"),
    ("looomix", "looomix/Node-Configs"),
    ("SylphNet", "ProblemTheCode/SylphNet-public"),
    ("M450ud", "M450ud/PrList"),
]

PROTOCOLS = (
    "vless://",
    "vmess://",
    "trojan://",
    "ss://",
    "ssr://",
    "hy2://",
    "hysteria2://",
    "hysteria://",
    "tuic://",
    "wireguard://",
)

BAD_TLDS = (".ru", ".su", ".by", ".ir", ".cn", ".kp", ".local", ".lan", ".internal")

SKIP_EXTS = {
    ".py", ".js", ".ts", ".go", ".java", ".c", ".cpp", ".h", ".rs", ".rb", ".php",
    ".sh", ".bat", ".ps1", ".yml", ".yaml", ".json", ".toml", ".xml", ".html", ".htm",
    ".css", ".scss", ".md", ".markdown", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe",
    ".apk", ".dmg", ".deb", ".rpm", ".lock", ".csv", ".log", ".ini", ".cfg", ".env",
    ".gitignore", ".gitattributes", ".editorconfig", ".ttf", ".woff", ".woff2", ".otf",
    ".dat", ".mmdb", ".hc", ".pyc", ".service", ".timer",
}

SKIP_DIR_PARTS = {
    ".github", ".git", "qr-codes", "qrcode", "tor-bridges", "assets",
    "images", "img", "docs", "scripts", "src", "node_modules", "popup",
    "fragment", "clash", "sing-box", "singbox", "mihomo", "archives",
    "history", "screenshots", "deploy", "sub-checker", "__pycache__",
}

PROTO_PRIORITY = {
    "REALITY": 0,
    "HY2": 1,
    "TUIC": 2,
    "VLESS-TLS": 3,
    "TROJAN-TLS": 4,
}

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")


def http_get(url: str, is_api: bool = False, timeout: int = 20) -> bytes | None:
    headers = {"User-Agent": "v2ray-sub-merger/2.0"}
    if is_api and GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception:
        return None


def should_fetch(path: str, size: int) -> bool:
    if size <= 0 or size > 15_000_000:
        return False
    lower = path.lower()
    parts = lower.split("/")
    if any(p in SKIP_DIR_PARTS for p in parts[:-1]):
        return False
    name = parts[-1]
    if name in {
        "license", "readme", "dockerfile", "makefile", "cname",
        "requirements.txt", "requirements-dev.txt", "robots.txt",
        "brokensource.txt", "badchannels.txt", "sources.txt", "urls.txt",
        "sni_ru.txt", "sitemap.txt", "llms.txt",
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
            if any(p in decoded for p in PROTOCOLS):
                return decoded
        except Exception:
            continue
    return None


def extract_configs(raw_bytes: bytes) -> list[str]:
    text = raw_bytes.decode("utf-8", errors="ignore")
    if not any(p in text for p in PROTOCOLS):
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
            if "#" in line:
                core, remark = line.split("#", 1)
                if " " in core or "\t" in core:
                    continue
                found.append(f"{core}#{remark}")
            else:
                if " " in line or "\t" in line:
                    continue
                found.append(line)
    return found


def normalize_and_tag(config: str, author: str) -> tuple[str, str]:
    if config.startswith("vmess://"):
        b64_part = config[8:].strip()
        try:
            pad = "=" * (-len(b64_part) % 4)
            data = json.loads(base64.b64decode(b64_part + pad).decode("utf-8"))
            if not isinstance(data, dict):
                return config, config
            dedup_key = (
                f"vmess|{data.get('add')}|{data.get('port')}|{data.get('id')}|"
                f"{data.get('net')}|{data.get('path')}|{data.get('sni')}|{data.get('host')}"
            )
            old_ps = str(data.get("ps", "")).strip()
            data["ps"] = f"[{author}] {old_ps}".strip()
            encoded = base64.b64encode(
                json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")
            return dedup_key, f"vmess://{encoded}"
        except Exception:
            return config, config

    if "#" in config:
        core, remark = config.split("#", 1)
        tagged_remark = f"{urllib.parse.quote(f'[{author}] ')}{remark}"
        return core, f"{core}#{tagged_remark}"
    return config, f"{config}#{urllib.parse.quote(f'[{author}]')}"


def classify_rf_safe(uri: str) -> tuple[str, str] | None:
    """
    Проверяет, подходит ли конфиг для подключения из РФ без очевидных дыр:
    - Только VLESS Reality, VLESS TLS, Hysteria2, TUIC, Trojan TLS
    - Строго запрещён allowInsecure=1 / insecure=1
    - Запрещены домены/SNI .ru/.by/.ir/.cn и локальные IP
    Возвращает (proto_badge, hostname) или None.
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

        # Отсекаем приватные/локальные IP сразу
        try:
            ip_obj = ipaddress.ip_address(host)
            if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast or ip_obj.is_reserved:
                return None
        except ValueError:
            if any(host.endswith(tld) for tld in BAD_TLDS):
                return None

        qs = {k.lower(): v[0] for k, v in urllib.parse.parse_qs(u.query, keep_blank_values=True).items()}

        # Строгий запрет allowInsecure
        if qs.get("allowinsecure", "0").lower() in ("1", "true") or qs.get("insecure", "0").lower() in ("1", "true"):
            return None

        sni = (qs.get("sni", "") or qs.get("peer", "") or qs.get("host", "")).strip().lower()
        if sni and any(sni.endswith(tld) for tld in BAD_TLDS):
            return None

        if scheme == "vless":
            sec = qs.get("security", "").lower()
            net = qs.get("type", "tcp").lower() or "tcp"
            if net not in ("tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"):
                return None
            if sec == "reality":
                pbk = qs.get("pbk", "").strip()
                if len(pbk) < 32 or not sni:
                    return None
                return "REALITY", host
            elif sec == "tls":
                return "VLESS-TLS", host
            return None

        elif scheme == "trojan":
            sec = qs.get("security", "tls").lower() or "tls"
            if sec != "tls":
                return None
            net = qs.get("type", "tcp").lower() or "tcp"
            if net not in ("tcp", "raw", "ws", "grpc", "xhttp", "splithttp", "httpupgrade"):
                return None
            return "TROJAN-TLS", host

        elif scheme in ("hysteria2", "hy2"):
            return "HY2", host

        elif scheme == "tuic":
            return "TUIC", host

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


def process_repo(label: str, repo: str) -> tuple[str, str, int, list[str], str]:
    meta_raw = http_get(f"https://api.github.com/repos/{repo}", is_api=True)
    if not meta_raw:
        return label, repo, 0, [], "not_found_or_error"

    branch = json.loads(meta_raw).get("default_branch", "main")
    tree_raw = http_get(
        f"https://api.github.com/repos/{repo}/git/trees/{branch}?recursive=1",
        is_api=True,
    )
    if not tree_raw:
        return label, repo, 0, [], "tree_error"

    tree = json.loads(tree_raw).get("tree", [])
    urls = [
        f"https://raw.githubusercontent.com/{repo}/{branch}/{urllib.parse.quote(item['path'])}"
        for item in tree
        if item.get("type") == "blob" and should_fetch(item["path"], item.get("size", 0))
    ]

    configs = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for raw_bytes in pool.map(http_get, urls):
            if raw_bytes:
                configs.extend(extract_configs(raw_bytes))

    return label, repo, len(urls), configs, "ok"


def main():
    socket.setdefaulttimeout(2.5)
    us_starts, us_ends = load_us_geoip(GEOIP_CSV)
    print(f"Loaded {len(us_starts)} US GeoIP ranges")

    seen_global: set[str] = set()
    final_configs: list[str] = []
    rf_candidates: list[dict] = []
    report_rows: list[tuple[str, str, str, int, int, int]] = []

    for label, repo in REPOS:
        _, _, files_cnt, raw_configs, status = process_repo(label, repo)
        added = 0
        for cfg in raw_configs:
            key, tagged = normalize_and_tag(cfg, label)
            if key in seen_global:
                continue
            seen_global.add(key)
            final_configs.append(tagged)
            added += 1

            rf_info = classify_rf_safe(cfg)
            if rf_info:
                proto_badge, host = rf_info
                rf_candidates.append({
                    "uri": cfg,
                    "tagged": tagged,
                    "proto": proto_badge,
                    "host": host,
                    "author": label,
                })

            if MAX_PER_AUTHOR > 0 and added >= MAX_PER_AUTHOR:
                break

        report_rows.append((label, repo, status, files_cnt, len(raw_configs), added))
        print(f"[{status.upper()}] {label} ({repo}): files={files_cnt}, raw={len(raw_configs)}, unique_added={added}")

    # 1. Записываем all_configs.txt с защитой от лимита GitHub 100 МБ
    all_title = base64.b64encode("All 50 Authors VPN".encode("utf-8")).decode("ascii")
    all_header = [
        f"#profile-title: base64:{all_title}",
        "#profile-update-interval: 3",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000000; expire=0",
    ]
    written_all = 0
    total_bytes = 0
    with open("all_configs.txt", "w", encoding="utf-8") as f:
        for ln in all_header:
            b = (ln + "\n").encode("utf-8")
            f.write(ln + "\n")
            total_bytes += len(b)
        for ln in final_configs:
            b = (ln + "\n").encode("utf-8")
            if total_bytes + len(b) > MAX_ALL_FILE_BYTES:
                break
            f.write(ln + "\n")
            total_bytes += len(b)
            written_all += 1

    # 2. Резолвим хосты RF-safe кандидатов и фильтруем по реальному GeoIP = US
    unique_hosts = list({c["host"] for c in rf_candidates})
    print(f"\nRF-safe configs: {len(rf_candidates)} | Unique hosts to GeoIP-check: {len(unique_hosts)}")

    host_ip_map: dict[str, str | None] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=100) as pool:
        futs = {pool.submit(resolve_host_ipv4, h): h for h in unique_hosts}
        for f in concurrent.futures.as_completed(futs):
            h = futs[f]
            try:
                host_ip_map[h] = f.result()
            except Exception:
                host_ip_map[h] = None

    us_candidates: list[dict] = []
    for c in rf_candidates:
        ip_str = host_ip_map.get(c["host"])
        if ip_str and is_us_ipv4(ip_str, us_starts, us_ends):
            c["entry_ip"] = ip_str
            us_candidates.append(c)

    us_candidates.sort(key=lambda x: PROTO_PRIORITY.get(x["proto"], 9))
    print(f"GeoIP-US + RF-safe configs: {len(us_candidates)}")

    us_all_title = base64.b64encode("US All RF-Safe VPN".encode("utf-8")).decode("ascii")
    us_all_header = [
        f"#profile-title: base64:{us_all_title}",
        "#profile-update-interval: 3",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000000; expire=0",
    ]
    with open("us_rf_all.txt", "w", encoding="utf-8") as f:
        f.write("\n".join(us_all_header + [c["tagged"] for c in us_candidates]) + "\n")

    with open("us_candidates.json", "w", encoding="utf-8") as f:
        json.dump(us_candidates, f, ensure_ascii=False)

    # 3. Генерируем README.md
    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    active_authors = sum(1 for row in report_rows if row[5] > 0)
    lines = [
        "# All VPN Configs Subscription (50 Authors + US RF-Safe Verified)",
        "",
        f"Последнее обновление: **{now_utc}**",
        f"Активных источников: **{active_authors} / {len(REPOS)}**",
        f"Всего уникальных конфигов: **{len(final_configs)}** (в `all_configs.txt` записано: **{written_all}**)",
        f"Кандидатов США (GeoIP=US + протоколы под РФ, без allowInsecure): **{len(us_candidates)}**",
        "",
        "## Ссылки для v2rayNG",
        "",
        "### 1. США — живая проверка выхода в US + протоколы под РФ (Рекомендуется)",
        "```",
        "https://raw.githubusercontent.com/Egor09390/all-vpn-sub/main/us_rf_verified.txt",
        "```",
        "",
        "### 2. США — полный пул (GeoIP=US + протоколы под РФ, без живого отсева)",
        "```",
        "https://raw.githubusercontent.com/Egor09390/all-vpn-sub/main/us_rf_all.txt",
        "```",
        "",
        "### 3. Все 50 авторов (все страны и протоколы)",
        "```",
        "https://raw.githubusercontent.com/Egor09390/all-vpn-sub/main/all_configs.txt",
        "```",
        "",
        "<!-- VERIFY_STATS -->",
        "",
        "## Статистика по авторам",
        "",
        "| Автор | Репозиторий | Статус | Файлов | Найдено строк | Уникальных |",
        "|---|---|---|---:|---:|---:|",
    ]
    for label, repo, status, fcnt, rcnt, acnt in report_rows:
        lines.append(f"| {label} | `{repo}` | {status} | {fcnt} | {rcnt} | {acnt} |")

    with open("README.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"\nDONE merge.py | all_configs.txt={total_bytes / (1024 * 1024):.2f} MB | us_rf_all={len(us_candidates)}")


if __name__ == "__main__":
    main()
