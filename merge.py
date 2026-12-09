import base64
import concurrent.futures
import datetime
import json
import os
import urllib.error
import urllib.parse
import urllib.request

# 0 = 100% конфигов каждого автора без ограничений
MAX_PER_AUTHOR = 0

REPOS = [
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

SKIP_EXTS = {
    ".py", ".js", ".ts", ".go", ".java", ".c", ".cpp", ".h", ".rs", ".rb", ".php",
    ".sh", ".bat", ".ps1", ".yml", ".yaml", ".json", ".toml", ".xml", ".html", ".htm",
    ".css", ".scss", ".md", ".markdown", ".png", ".jpg", ".jpeg", ".gif", ".svg",
    ".ico", ".webp", ".bmp", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe",
    ".apk", ".dmg", ".deb", ".rpm", ".lock", ".csv", ".log", ".ini", ".cfg", ".env",
    ".gitignore", ".gitattributes", ".editorconfig", ".ttf", ".woff", ".woff2",
}

SKIP_DIR_PARTS = {
    ".github", ".git", "qr-codes", "qrcode", "tor-bridges", "assets",
    "images", "img", "docs", "scripts", "src", "node_modules", "popup",
    "fragment", "clash", "sing-box", "singbox", "mihomo",
}

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")


def http_get(url: str, is_api: bool = False, timeout: int = 25) -> bytes | None:
    headers = {"User-Agent": "v2ray-sub-merger/1.0"}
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
    if name in {"license", "readme", "dockerfile", "makefile", "cname", "requirements.txt", "robots.txt"}:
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
            # Убираем случайные пробелы только если они в самом URL до #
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
    seen_global: set[str] = set()
    final_configs: list[str] = []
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
            if MAX_PER_AUTHOR > 0 and added >= MAX_PER_AUTHOR:
                break
        report_rows.append((label, repo, status, files_cnt, len(raw_configs), added))
        print(f"[{status.upper()}] {label} ({repo}): files={files_cnt}, raw={len(raw_configs)}, unique_added={added}")

    profile_title = base64.b64encode("All 17 Authors VPN".encode("utf-8")).decode("ascii")
    header = [
        f"#profile-title: base64:{profile_title}",
        "#profile-update-interval: 3",
        "#subscription-userinfo: upload=0; download=0; total=10737418240000000; expire=0",
    ]
    plain_output = "\n".join(header + final_configs) + "\n"
    with open("all_configs.txt", "w", encoding="utf-8") as f:
        f.write(plain_output)

    now_utc = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# All VPN Configs Subscription",
        "",
        f"Последнее обновление: **{now_utc}**",
        f"Всего уникальных конфигов: **{len(final_configs)}**",
        "",
        "## Ссылка для v2rayNG",
        "",
        "```",
        "https://raw.githubusercontent.com/Egor09390/all-vpn-sub/main/all_configs.txt",
        "```",
        "",
        "## Статистика по авторам",
        "",
        "| Автор | Репозиторий | Статус | Файлов | Найдено строк | Добавлено уникальных |",
        "|---|---|---|---:|---:|---:|",
    ]
    for label, repo, status, fcnt, rcnt, acnt in report_rows:
        lines.append(f"| {label} | `{repo}` | {status} | {fcnt} | {rcnt} | {acnt} |")

    with open("README.md", "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")

    print(f"\nTOTAL UNIQUE CONFIGS: {len(final_configs)}")
    print(f"FILE SIZE: {os.path.getsize('all_configs.txt') / (1024 * 1024):.2f} MB")


if __name__ == "__main__":
    main()
