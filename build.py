#!/usr/bin/env python3
"""Build sing-box rule-sets (geo, geo-lite, asn) from upstream domain and IP lists."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Iterable
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request

ROOT = Path(__file__).resolve().parent
RESOURCES_DIR = ROOT / "resouces"
BM7_BASE = "https://raw.githubusercontent.com/blackmatrix7/ios_rule_script/master/rule/Clash"

LITE_BM7_RULES: dict[str, str] = {
    "abema": "AbemaTV/AbemaTV",
    "apple": "Apple/Apple_Classical",
    "applemusic": "AppleMusic/AppleMusic",
    "bilibili": "BiliBili/BiliBili",
    "bahamut": "Bahamut/Bahamut",
    "cloudflare": "Cloudflare/Cloudflare",
    "google": "Google/Google",
    "github": "GitHub/GitHub",
    "microsoft": "Microsoft/Microsoft",
    "netflix": "Netflix/Netflix",
    "openai": "OpenAI/OpenAI",
    "onedrive": "OneDrive/OneDrive",
    "pixiv": "Pixiv/Pixiv",
    "proxy": "ProxyLite/ProxyLite",
    "spotify": "Spotify/Spotify",
    "telegram": "Telegram/Telegram",
    "twitter": "Twitter/Twitter",
    "tiktok": "TikTok/TikTok",
    "youtube": "YouTube/YouTube",
    "proxymedia": "GlobalMedia/GlobalMedia",
}

DOMAIN_MULTI_LABEL_RE = re.compile(
    r"^((?=.{3,255})[a-zA-Z0-9][-_a-zA-Z0-9]{0,62}(?:\.[a-zA-Z0-9][-_a-zA-Z0-9]{0,62})+)"
)
DOMAIN_ANY_LABEL_RE = re.compile(
    r"^((?=.{1,255})[a-zA-Z0-9][-_a-zA-Z0-9]{0,62}(?:\.[a-zA-Z0-9][-_a-zA-Z0-9]{0,62})*)"
)
DNSMASQ_SERVER_RE = re.compile(r"^server=/([^/]+)/")
CUSTOM_DOMAIN_RE = re.compile(r"^domain:([^:]+)(?:$|:@.+)")
CUSTOM_RESERVE_RE = re.compile(r"^((?:full|regexp|keyword):[^:]+)(?:$|:@.+)")
DIRECT_EXCLUDE_RE = re.compile(r"google|manhua|ooklaserver|acg\.rip")


def fetch_bytes(url: str, retries: int = 3, timeout: int = 30) -> bytes:
    """Download URL content as bytes with retry and exponential backoff."""
    req = urllib.request.Request(url, headers={"User-Agent": "meta-rules-dat-builder"})
    last_err: Exception | None = None
    for attempt in range(retries):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, TimeoutError) as err:
            last_err = err
            if attempt + 1 < retries:
                time.sleep(2**attempt)
    raise RuntimeError(f"Failed to fetch {url}: {last_err}") from last_err


def fetch_text(url: str) -> str:
    """Download URL content decoded as UTF-8 text."""
    return fetch_bytes(url).decode("utf-8", errors="replace")


def fetch_all_texts(urls: dict[str, str], max_workers: int = 8) -> dict[str, str]:
    """Concurrently fetch a mapping of name -> URL into name -> text."""
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = {key: pool.submit(fetch_text, url) for key, url in urls.items()}
        return {key: fut.result() for key, fut in futures.items()}


def download_file(url: str, dest: Path) -> None:
    """Download URL content directly to a local file."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_bytes(fetch_bytes(url))


def run_cmd(cmd: list[str], cwd: Path) -> None:
    """Run an external command in cwd, raising on failure."""
    subprocess.run(cmd, cwd=cwd, check=True)


def write_lines(path: Path, lines: Iterable[str], append: bool = False) -> None:
    """Write or append lines with trailing newline when non-empty."""
    items = list(lines)
    content = "\n".join(items) + ("\n" if items else "")
    if append:
        existing = path.read_text(encoding="utf-8") if path.exists() else ""
        if existing and not existing.endswith("\n") and content:
            existing += "\n"
        path.write_text(existing + content, encoding="utf-8")
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


def sort_unique_ci(lines: Iterable[str]) -> list[str]:
    """Deduplicate case-insensitively and sort case-insensitively."""
    seen: dict[str, str] = {}
    for line in lines:
        key = line.lower()
        if key not in seen:
            seen[key] = line
    return sorted(seen.values(), key=str.lower)


def find_redundant_domains(lines: Iterable[str]) -> set[str]:
    """Find duplicate or subdomain entries already covered by a parent domain."""
    label_lists: list[list[str]] = []
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        label_lists.append(line.lower().split("."))

    label_lists.sort(key=len)
    tree: dict[str, object] = {}
    leaf = object()
    redundant: set[str] = set()

    for labels in label_lists:
        domain = ".".join(labels)
        node: dict[str, object] = tree
        while labels:
            label = labels.pop()
            child = node.get(label)
            if child is leaf:
                redundant.add(domain)
                break
            if child is None:
                if not labels:
                    node[label] = leaf
                    break
                child_dict: dict[str, object] = {}
                node[label] = child_dict
                node = child_dict
            else:
                node = child  # type: ignore[assignment]
    return redundant


def prune_domains(candidates: Iterable[str], need_to_remove: Iterable[str]) -> list[str]:
    """Remove redundant subdomains and explicit exclusion entries."""
    cleaned = [line.strip() for line in candidates if line.strip()]
    to_remove = find_redundant_domains(cleaned)
    to_remove.update(
        line.strip().lower()
        for line in need_to_remove
        if line.strip() and not line.lstrip().startswith("#")
    )
    return [line for line in cleaned if line.lower() not in to_remove]


def extract_matches(lines: Iterable[str], pattern: re.Pattern[str]) -> list[str]:
    """Extract group(1) from lines matching pattern at start of line."""
    results: list[str] = []
    for line in lines:
        match = pattern.match(line)
        if match:
            results.append(match.group(1))
    return results


def parse_chinamax_domains(text: str) -> list[str]:
    """Convert Clash ChinaMax domain rules to v2fly domain-list syntax."""
    results: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("."):
            results.append(line[1:])
        else:
            results.append(f"full:{line}")
    return results


def parse_hosts_zeros(text: str) -> list[str]:
    """Extract hostnames from 0.0.0.0 hosts entries."""
    results: list[str] = []
    for line in text.splitlines():
        if "0.0.0.0" in line:
            parts = line.split()
            if len(parts) >= 2:
                results.append(parts[1])
    return results


def parse_clash_list(text: str) -> list[str]:
    """Convert Clash .list domain rules to v2fly domain-list syntax."""
    results: list[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("IP-CIDR"):
            continue
        if line.startswith("PROCESS-NAME,"):
            line = line[len("PROCESS-NAME,") :]
        line = (
            line.replace("DOMAIN,", "full:")
            .replace("DOMAIN-SUFFIX,", "")
            .replace("DOMAIN-KEYWORD,", "keyword:")
        )
        results.append(line)
    return results


def parse_trackers_all(text: str) -> list[str]:
    """Extract tracker hostnames from TrackersListCollection all.txt."""
    results: list[str] = []
    for line in text.splitlines():
        if re.search(r"\.[A-Za-z]", line) and "tracker" not in line:
            cleaned = re.sub(r"^.*//", "", line)
            cleaned = re.sub(r":.*/.*", "", cleaned)
            if cleaned:
                results.append(cleaned)
    return results


def parse_china_domain_yaml(text: str) -> list[str]:
    """Convert Clash China_Domain.yaml entries to v2fly domain-list syntax."""
    results: list[str] = []
    for line in text.splitlines():
        if "-" in line and "#" not in line and "acg.rip" not in line:
            cleaned = (
                line.replace("  - '+.", "")
                .replace("  - '", "full:")
                .replace("'", "")
            )
            results.append(cleaned)
    return results


def parse_clash_yaml_domains(text: str) -> list[str]:
    """Convert Clash YAML DOMAIN* entries to v2fly domain-list syntax."""
    results: list[str] = []
    for line in text.splitlines():
        if "DOMAIN" in line and "#" not in line:
            cleaned = (
                line.replace("  - DOMAIN,", "full:")
                .replace("  - DOMAIN-SUFFIX,", "")
                .replace("  - DOMAIN-KEYWORD,", "keyword:")
            )
            results.append(cleaned)
    return results


def merge_steam_cn(steam_path: Path, steamcn_text: str) -> None:
    """Annotate matching entries in community/data/steam with @cn."""
    steam_lines = steam_path.read_text(encoding="utf-8").splitlines()
    for raw in steamcn_text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        rule = (
            line.replace("DOMAIN,", "")
            .replace("DOMAIN-SUFFIX,", "")
            .replace("DOMAIN-KEYWORD,", "keyword:")
            .strip()
        )
        if not rule or any(f"{rule} @cn" in item for item in steam_lines):
            continue
        steam_lines = [
            f"{item} @cn" if rule in item else item for item in steam_lines
        ]
    write_lines(steam_path, steam_lines)


def build_geosite() -> None:
    """Prepare community/data rules and compile custom/publish/geosite.dat."""
    print("[1/3] Building geosite.dat...")
    gfw_dir = ROOT / "gfwlist2dnsmasq"
    run_cmd(["bash", "./gfwlist2dnsmasq.sh", "-l", "-o", "./temp-gfwlist.txt"], cwd=gfw_dir)
    gfw_domains = extract_matches(
        (gfw_dir / "temp-gfwlist.txt").read_text(encoding="utf-8").splitlines(),
        DOMAIN_MULTI_LABEL_RE,
    )

    urls = {
        "chinamax": f"{BM7_BASE}/ChinaMax/ChinaMax_Domain.txt",
        "google_china": "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/google.china.conf",
        "apple_china": "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/apple.china.conf",
        "custom_proxy": "https://raw.githubusercontent.com/Loyalsoldier/domain-list-custom/release/geolocation-!cn.txt",
        "win_spy": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
        "win_update": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/update.txt",
        "win_extra": "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/extra.txt",
        "steam_cn": f"{BM7_BASE}/SteamCN/SteamCN.list",
        "biliintl": "https://raw.githubusercontent.com/xishang0128/rules/main/biliintl.list",
        "onedrive": f"{BM7_BASE}/OneDrive/OneDrive.list",
        "sharepoint": "https://raw.githubusercontent.com/xishang0128/rules/main/sharepoint.list",
        "private_tracker": f"{BM7_BASE}/PrivateTracker/PrivateTracker.list",
        "trackers_all": "https://raw.githubusercontent.com/XIU2/TrackersListCollection/master/all.txt",
        "httpdns": f"{BM7_BASE}/BlockHttpDNS/BlockHttpDNS.list",
    }
    fetched = fetch_all_texts(urls)

    direct_extra = (RESOURCES_DIR / "direct.txt").read_text(encoding="utf-8").splitlines()
    direct_remove = (RESOURCES_DIR / "direct-need-to-remove.txt").read_text(encoding="utf-8").splitlines()
    proxy_extra = (RESOURCES_DIR / "proxy.txt").read_text(encoding="utf-8").splitlines()
    proxy_remove = (RESOURCES_DIR / "proxy-need-to-remove.txt").read_text(encoding="utf-8").splitlines()

    google_domains = extract_matches(fetched["google_china"].splitlines(), DNSMASQ_SERVER_RE)
    apple_domains = extract_matches(fetched["apple_china"].splitlines(), DNSMASQ_SERVER_RE)
    custom_proxy_non_cn = [
        line for line in fetched["custom_proxy"].splitlines() if ":@cn" not in line
    ]

    direct_candidates = sort_unique_ci(
        parse_chinamax_domains(fetched["chinamax"]) + direct_extra
    )
    proxy_candidates = sort_unique_ci(
        gfw_domains
        + google_domains
        + apple_domains
        + extract_matches(custom_proxy_non_cn, CUSTOM_DOMAIN_RE)
        + proxy_extra
    )
    proxy_reserve = sort_unique_ci(extract_matches(custom_proxy_non_cn, CUSTOM_RESERVE_RE))

    pruned_direct = prune_domains(direct_candidates, direct_remove)
    pruned_proxy = prune_domains(proxy_candidates, proxy_remove)

    community_data = ROOT / "community" / "data"
    cn_lines = extract_matches(
        sort_unique_ci(line for line in pruned_direct if not DIRECT_EXCLUDE_RE.search(line)),
        DOMAIN_ANY_LABEL_RE,
    )
    write_lines(community_data / "cn", cn_lines)

    geo_cn_extra = extract_matches(
        sort_unique_ci(line for line in direct_extra if not DIRECT_EXCLUDE_RE.search(line)),
        DOMAIN_ANY_LABEL_RE,
    )
    write_lines(community_data / "geolocation-cn", geo_cn_extra, append=True)

    geo_not_cn = [
        line
        for line in extract_matches(sort_unique_ci(pruned_proxy), DOMAIN_ANY_LABEL_RE)
        if not line.endswith(".cn")
    ]
    write_lines(community_data / "geolocation-!cn", geo_not_cn)
    write_lines(
        community_data / "geolocation-!cn",
        proxy_reserve + ["ipleak.net", "browserleaks.org"],
        append=True,
    )

    write_lines(community_data / "google-cn", [f"full:{d}" for d in google_domains])
    write_lines(community_data / "apple-cn", [f"full:{d}" for d in apple_domains])
    write_lines(community_data / "gfw", gfw_domains, append=True)
    write_lines(community_data / "win-spy", parse_hosts_zeros(fetched["win_spy"]))
    write_lines(community_data / "win-update", parse_hosts_zeros(fetched["win_update"]))
    write_lines(community_data / "win-extra", parse_hosts_zeros(fetched["win_extra"]))

    merge_steam_cn(community_data / "steam", fetched["steam_cn"])

    write_lines(community_data / "biliintl", fetched["biliintl"].splitlines())
    write_lines(
        community_data / "onedrive",
        parse_clash_list(fetched["onedrive"]) + ["sharepoint.cn"],
    )
    write_lines(community_data / "sharepoint", fetched["sharepoint"].splitlines())
    write_lines(
        community_data / "tracker",
        parse_clash_list(fetched["private_tracker"])
        + parse_trackers_all(fetched["trackers_all"]),
    )
    write_lines(community_data / "httpdns", parse_clash_list(fetched["httpdns"]))
    write_lines(community_data / "category-dev", ["zed.dev"], append=True)

    run_cmd(["go", "run", "./", "--datapath=../community/data"], cwd=ROOT / "custom")


def build_geosite_lite() -> None:
    """Prepare community/data-lite rules and compile community/geosite-lite.dat."""
    print("[2/3] Building geosite-lite.dat...")
    community_dir = ROOT / "community"
    data_dir = community_dir / "data"
    lite_dir = community_dir / "data-lite"
    lite_dir.mkdir(parents=True, exist_ok=True)

    for name in ("biliintl", "ehentai", "private"):
        shutil.copy2(data_dir / name, lite_dir / name)

    urls = {"cn": f"{BM7_BASE}/China/China_Domain.yaml"}
    urls.update({name: f"{BM7_BASE}/{path}.yaml" for name, path in LITE_BM7_RULES.items()})
    fetched = fetch_all_texts(urls)

    write_lines(lite_dir / "cn", parse_china_domain_yaml(fetched["cn"]))
    for name in LITE_BM7_RULES:
        write_lines(lite_dir / name, parse_clash_yaml_domains(fetched[name]))

    write_lines(
        lite_dir / "proxy",
        ["include:google", "include:github", "include:netflix", "ipleak.net", "browserleaks.org"],
        append=True,
    )
    write_lines(
        lite_dir / "openai",
        ["full:o33249.ingest.sentry.io", "openai.com"],
        append=True,
    )

    run_cmd(
        ["go", "run", "./", "--datapath=./data-lite", "--outputname", "geosite-lite.dat"],
        cwd=community_dir,
    )


def convert_sing_rules() -> None:
    """Download geoip/asn databases and convert all rule-sets for sing-box."""
    print("[3/3] Converting to sing-box rule-sets...")
    sing_dir = ROOT / "sing-rule"
    convert_dir = ROOT / "convert"
    for rel in ("geo/geosite", "geo/geoip", "geo-lite/geosite", "geo-lite/geoip", "asn"):
        (sing_dir / rel).mkdir(parents=True, exist_ok=True)

    downloads = {
        "https://github.com/Loyalsoldier/geoip/raw/release/geoip.dat": ROOT / "geoip.dat",
        "https://github.com/xishang0128/geoip/raw/release/geoip.dat": ROOT / "geoip-lite.dat",
        "https://raw.githubusercontent.com/xishang0128/geoip/release/GeoLite2-ASN.mmdb": convert_dir / "GeoLite2-ASN.mmdb",
    }
    with ThreadPoolExecutor(max_workers=3) as pool:
        futures = [pool.submit(download_file, url, dest) for url, dest in downloads.items()]
        for fut in futures:
            fut.result()

    run_cmd(["go", "build", "-o", "converter", "."], cwd=convert_dir)
    converter = str(convert_dir / "converter")
    conversions = [
        [converter, "geosite", "-f", "../custom/publish/geosite.dat", "-o", "../sing-rule/geo/geosite", "-t", "sing-box"],
        [converter, "geoip", "-f", "../geoip.dat", "-o", "../sing-rule/geo/geoip", "-t", "sing-box"],
        [converter, "geosite", "-f", "../community/geosite-lite.dat", "-o", "../sing-rule/geo-lite/geosite", "-t", "sing-box"],
        [converter, "geoip", "-f", "../geoip-lite.dat", "-o", "../sing-rule/geo-lite/geoip", "-t", "sing-box"],
        [converter, "asn", "-o", "../sing-rule/asn", "-t", "sing-box"],
    ]
    for cmd in conversions:
        run_cmd(cmd, cwd=convert_dir)


def main() -> None:
    build_geosite()
    build_geosite_lite()
    convert_sing_rules()
    print("Done.")


if __name__ == "__main__":
    main()
