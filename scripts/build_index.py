#!/usr/bin/env python3
"""
Auto-builds a unified exteraGram / Telegator `extera-plugins.json` (schema v1)
index from public GitHub repositories and `extera-plugins.json` indexes.

Safety guarantees:
- Pure Python stdlib (zero third-party deps).
- Never executes plugin code (uses AST literal evaluation + regex fallback).
- Pins standalone GitHub `.plugin` URLs to immutable commit SHAs so SHA-256
  digests remain valid even after upstream pushes.
- Emits `extera-plugins.json` strictly under 950 KB (compatible with the 1 MB
  client limit in Telegator & exteraGram) and `extera-plugins-full.json`
  with all valid discovered entries.
"""

from __future__ import annotations

import ast
import datetime as dt
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

TOKEN = os.environ.get("GITHUB_TOKEN", "").strip()
UA = "telegator-plugins-indexer/1.0 (+https://github.com/expirt/telegator-plugins)"
API = "https://api.github.com"

MAX_PLUGIN_BYTES = 2 * 1024 * 1024
MAX_ARCHIVE_BYTES = 10 * 1024 * 1024
MAX_COMPACT_INDEX_BYTES = 940 * 1024
MAX_DOWNLOADS_PER_RUN = 1200

SEED_REPOS = [
    "mr-Vestr/plugins",
    "AyugramTop/Plugins",
    "AlexeiCrystal/extera-plugins",
    "koresent/tg-plugins",
    "0x11DFE/Auto-Forwarder-Plugin",
    "hesCalledAJ/MusicPlus",
    "Th3Nekit/Th3ProxyTools",
    "nonFeature/LiteGram",
    "py-sato/Privacy-Cleaner",
    "MKultra6969/MK_OlbanskiyLang",
    "Delliaf/exteraGram-chat-export-ai",
    "ErfSharp/AyuGram-Text-Logger",
    "ownermorax/Chat-Export",
    "fan-world-me/extragram_plugins",
    "Aoki222/tdl-plugin",
    "WizKids-cell/GiftVision",
    "90Sawat/auto-otvet",
    "mango-plugins/soundpad-plugin-for-exteragram",
    "ANT1VEN0M/Bunker-Auto-Engine",
    "immat0x1/extera-plugins-test",
    "repinek/LegacyGram",
    "packit-repos/packit-testovoe",
    "Perdonus/ModMaker",
]

SEED_CHANNELS = [
    "exteraPluginsSup",
    "exteraPlugins",
    "quantaplugins",
    "exteraPluginsRobot",
]

REPO_SEARCH_QUERIES = [
    "exteragram plugin",
    "exteragram plugins",
    "exteraless plugin",
    "ayugram plugin",
    "extera-plugins",
    "topic:exteragram-plugin",
    "topic:exteragram-plugins",
]

CODE_SEARCH_QUERIES = [
    "filename:extera-plugins.json",
    "extension:plugin base_plugin BasePlugin",
    "extension:plugin __id__ __name__ __version__",
    "extension:plugin from base_plugin import",
]

IGNORE_REPO_SUBSTRINGS = (
    "telegator-plugins",
    "exterastore",
    "exterasquad/exteragram",
    "exteraless/exteraless",
    "plugin-skill",
    "plugins-pysdk",
    "exteragram-docs",
    "documentation",
)

IGNORE_PATH_PARTS = (
    "/node_modules/",
    "/.git/",
    "/__pycache__/",
    "/tests/",
    "/test/",
)

REQ_HEADERS = {
    "User-Agent": UA,
    "Accept": "application/vnd.github+json",
    "X-GitHub-Api-Version": "2022-11-28",
}
if TOKEN:
    REQ_HEADERS["Authorization"] = f"Bearer {TOKEN}"


def http_get(url: str, accept_json: bool = True, max_bytes: int = MAX_ARCHIVE_BYTES, timeout: int = 20) -> bytes | None:
    headers = dict(REQ_HEADERS) if "api.github.com" in url else {"User-Agent": UA}
    if not accept_json:
        headers.pop("Accept", None)
    req = urllib.request.Request(url, headers=headers)
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    return None
                return data
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                remaining = e.headers.get("X-RateLimit-Remaining")
                reset = e.headers.get("X-RateLimit-Reset")
                if remaining == "0" and reset:
                    wait = max(1, min(65, int(reset) - int(time.time()) + 2))
                    print(f"[rate-limit] sleeping {wait}s for {url}", file=sys.stderr)
                    time.sleep(wait)
                    continue
                if e.code == 429 and attempt < 2:
                    time.sleep(3 * (attempt + 1))
                    continue
            if e.code in (404, 422, 451):
                return None
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            print(f"[http {e.code}] {url}", file=sys.stderr)
            return None
        except Exception as e:
            if attempt < 2:
                time.sleep(1.5 * (attempt + 1))
                continue
            print(f"[err] {url}: {e}", file=sys.stderr)
            return None
    return None


def gh_json(path: str) -> Any:
    raw = http_get(f"{API}/{path.lstrip('/')}", accept_json=True, max_bytes=8 * 1024 * 1024)
    if not raw:
        return None
    try:
        return json.loads(raw.decode("utf-8", errors="replace"))
    except Exception:
        return None


def is_valid_sha256(s: str) -> bool:
    return bool(s) and len(s) == 64 and all(c in "0123456789abcdefABCDEF" for c in s)


def parse_version_tuple(v: str) -> tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", v or "")]
    return tuple(nums[:5]) if nums else (0,)


def clean_str(val: Any, max_len: int = 240) -> str:
    if val is None:
        return ""
    s = str(val).strip()
    s = re.sub(r"\s+", " ", s)
    if len(s) > max_len:
        s = s[: max_len - 1].rstrip() + "…"
    return s


def sanitize_id(raw_id: str, fallback: str) -> str:
    s = (raw_id or "").strip()
    if not s:
        s = fallback
    s = re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._-")
    return s[:80] or "plugin"


def extract_python_meta(text: str) -> dict[str, Any]:
    """Safely extract top-level metadata constants without executing code."""
    keys = {
        "__id__": "id",
        "__name__": "name",
        "__description__": "description",
        "__author__": "author",
        "__version__": "version",
        "__icon__": "icon",
        "__app_version__": "app_version",
        "__min_version__": "min_version",
        "__sdk_version__": "sdk_version",
        "__category__": "category",
        "__requirements__": "requirements",
    }
    meta: dict[str, Any] = {}
    try:
        tree = ast.parse(text)
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in keys:
                        try:
                            val = ast.literal_eval(node.value)
                            meta[keys[target.id]] = val
                        except Exception:
                            pass
            elif isinstance(node, ast.AnnAssign):
                if isinstance(node.target, ast.Name) and node.target.id in keys and node.value is not None:
                    try:
                        val = ast.literal_eval(node.value)
                        meta[keys[node.target.id]] = val
                    except Exception:
                        pass
    except SyntaxError:
        pass

    # Regex fallback for missing string fields
    for py_key, out_key in keys.items():
        if out_key in meta:
            continue
        m = re.search(rf'^\s*{re.escape(py_key)}\s*=\s*([rbu]?["\'])(.*?)\1', text, re.M)
        if m:
            meta[out_key] = m.group(2)
    return meta


def looks_like_extera_plugin(text: str, meta: dict[str, Any]) -> bool:
    markers = ("base_plugin", "BasePlugin", "client_utils", "hook_utils", "ui.settings", "android_utils", "exteragram")
    hits = sum(1 for m in markers if m in text)
    if hits >= 1:
        return True
    return bool(meta.get("id") and meta.get("name") and meta.get("version"))


def normalize_category(raw: Any) -> list[str] | None:
    if isinstance(raw, (list, tuple)):
        cats = [clean_str(x, 32) for x in raw if clean_str(x, 32)]
        return cats[:3] or None
    if isinstance(raw, str):
        c = clean_str(raw, 48)
        if not c:
            return None
        parts = [p.strip() for p in re.split(r"[,;/]", c) if p.strip()]
        return parts[:3] or None
    return None


def normalize_requirements(raw: Any) -> list[str] | None:
    if isinstance(raw, (list, tuple)):
        reqs = [clean_str(x, 64) for x in raw if clean_str(x, 64)]
        return reqs[:12] or None
    if isinstance(raw, str):
        parts = [p.strip() for p in re.split(r"[,;\s]+", raw) if p.strip()]
        return parts[:12] or None
    return None


def normalize_icon(raw: Any, base_raw_url: str) -> str | None:
    if not isinstance(raw, str):
        return None
    s = raw.strip()
    if s.startswith("https://"):
        return s
    if s and "/" in s and s.lower().endswith((".png", ".jpg", ".jpeg", ".webp")):
        if not s.startswith(("/", "\\", "http://")) and ".." not in s:
            return base_raw_url.rstrip("/") + "/" + s.lstrip("/")
    return None


def discover_repos() -> dict[str, dict[str, Any]]:
    discovered: dict[str, dict[str, Any]] = {}

    def add_repo(full_name: str, stars: int = 0, pushed_at: str = "", fork: bool = False):
        fn = full_name.strip().strip("/")
        if "/" not in fn:
            return
        low = fn.lower()
        if any(bad in low for bad in IGNORE_REPO_SUBSTRINGS):
            return
        cur = discovered.get(low)
        if cur is None:
            discovered[low] = {"full_name": fn, "stars": stars, "pushed_at": pushed_at, "fork": fork}
        else:
            cur["stars"] = max(cur["stars"], stars)
            if pushed_at > cur["pushed_at"]:
                cur["pushed_at"] = pushed_at

    for r in SEED_REPOS:
        add_repo(r)

    # Repository search
    for q in REPO_SEARCH_QUERIES:
        url = f"search/repositories?q={urllib.parse.quote(q)}&sort=updated&per_page=50"
        data = gh_json(url)
        if not data:
            continue
        for item in data.get("items", []):
            fn = item.get("full_name", "")
            if item.get("archived") and item.get("stargazers_count", 0) < 2:
                continue
            add_repo(fn, item.get("stargazers_count", 0), item.get("pushed_at", ""), bool(item.get("fork")))
        time.sleep(1.0)

    # Code search (gets repos whose name/description doesn't say exteragram)
    for q in CODE_SEARCH_QUERIES:
        for page in (1, 2):
            url = f"search/code?q={urllib.parse.quote(q)}&per_page=100&page={page}"
            data = gh_json(url)
            if not data:
                break
            items = data.get("items", [])
            for item in items:
                repo = item.get("repository") or {}
                fn = repo.get("full_name", "")
                if fn:
                    add_repo(fn, repo.get("stargazers_count", 0), "", bool(repo.get("fork")))
            if len(items) < 100:
                break
            time.sleep(2.5)

    print(f"[discover] found {len(discovered)} candidate repos")
    return discovered


def main() -> int:
    candidates = discover_repos()
    # Sort seeds first, then higher stars & recent push
    seed_set = {s.lower() for s in SEED_REPOS}
    ordered = sorted(
        candidates.values(),
        key=lambda r: (0 if r["full_name"].lower() in seed_set else 1, -r["stars"], r["fork"]),
    )

    entries_by_id: dict[str, tuple[tuple[int, int, tuple[int, ...], str], dict[str, Any]]] = {}
    scanned_sources: list[dict[str, Any]] = []
    channels: set[str] = set(SEED_CHANNELS)
    downloads = 0
    repos_with_plugins = 0

    def consider_entry(entry: dict[str, Any], from_index: bool, stars: int, updated_at: str):
        pid_key = entry["id"].lower()
        rank = (
            1 if from_index else 0,
            stars,
            parse_version_tuple(entry["version"]),
            updated_at or "",
        )
        prev = entries_by_id.get(pid_key)
        if prev is None or rank > prev[0]:
            entries_by_id[pid_key] = (rank, entry)

    for cand in ordered:
        fn = cand["full_name"]
        info = gh_json(f"repos/{fn}")
        if not info or info.get("private") or info.get("disabled"):
            continue
        default_branch = info.get("default_branch") or "HEAD"
        stars = int(info.get("stargazers_count") or 0)
        pushed_at = str(info.get("pushed_at") or "")
        owner = (info.get("owner") or {}).get("login") or fn.split("/")[0]
        owner_avatar = (info.get("owner") or {}).get("avatar_url") or f"https://github.com/{owner}.png?size=128"

        branch_info = gh_json(f"repos/{fn}/branches/{urllib.parse.quote(default_branch)}")
        commit_sha = ((branch_info or {}).get("commit") or {}).get("sha") or default_branch
        tree = gh_json(f"repos/{fn}/git/trees/{commit_sha}?recursive=1")
        if not tree or "tree" not in tree:
            continue

        blobs = [it for it in tree["tree"] if it.get("type") == "blob"]
        index_paths = [b["path"] for b in blobs if b["path"].endswith("extera-plugins.json")]
        plugin_blobs = [
            b for b in blobs
            if b["path"].lower().endswith(".plugin")
            and not any(bad in f"/{b['path'].lower()}" for bad in IGNORE_PATH_PARTS)
            and 40 <= int(b.get("size") or 0) <= MAX_PLUGIN_BYTES
        ]

        if not index_paths and not plugin_blobs:
            continue

        repo_count = 0
        raw_base = f"https://raw.githubusercontent.com/{fn}/{commit_sha}"

        # 1. Parse any extera-plugins.json index files in this repo
        for ipath in index_paths:
            iurl = f"{raw_base}/{urllib.parse.quote(ipath)}"
            raw = http_get(iurl, accept_json=False, max_bytes=1024 * 1024)
            if not raw:
                continue
            try:
                doc = json.loads(raw.decode("utf-8", errors="replace"))
            except Exception:
                continue
            if doc.get("schema") != 1 or not isinstance(doc.get("plugins"), list):
                continue
            idir = ipath.rsplit("/", 1)[0] + "/" if "/" in ipath else ""
            sub_base = f"{raw_base}/{urllib.parse.quote(idir, safe='/')}"
            for p in doc["plugins"]:
                if not isinstance(p, dict):
                    continue
                pid = sanitize_id(str(p.get("id") or ""), "")
                pname = clean_str(p.get("name"), 80)
                pver = clean_str(p.get("version"), 32)
                pfile = str(p.get("file") or "").strip()
                psha = str(p.get("sha256") or "").strip().lower()
                psize = int(p.get("size") or 0)
                if not pid or not pname or not pver or not pfile or not is_valid_sha256(psha) or psize <= 0:
                    continue
                if pfile.startswith("https://"):
                    file_url = pfile
                elif pfile.startswith(("http://", "/", "\\")) or ".." in pfile.split("/"):
                    continue
                else:
                    file_url = sub_base + urllib.parse.quote(pfile, safe="/")
                entry: dict[str, Any] = {
                    "id": pid,
                    "name": pname,
                    "version": pver,
                    "file": file_url,
                    "sha256": psha,
                    "size": psize,
                }
                desc = clean_str(p.get("description"), 240)
                if desc:
                    entry["description"] = desc
                author = clean_str(p.get("author") or owner, 64)
                if author:
                    entry["author"] = author
                icon = normalize_icon(p.get("icon"), sub_base) or owner_avatar
                if icon:
                    entry["icon"] = icon
                cats = normalize_category(p.get("category"))
                if cats:
                    entry["category"] = cats
                reqs = normalize_requirements(p.get("requirements"))
                if reqs:
                    entry["requirements"] = reqs
                app_v = clean_str(p.get("app_version"), 32)
                if app_v:
                    entry["app_version"] = app_v
                sdk_v = clean_str(p.get("sdk_version"), 32)
                if sdk_v:
                    entry["sdk_version"] = sdk_v
                upd = clean_str(p.get("updated_at") or pushed_at[:10], 32)
                if upd:
                    entry["updated_at"] = upd
                consider_entry(entry, from_index=True, stars=stars, updated_at=upd)
                repo_count += 1

        # 2. Parse standalone .plugin files safely (without executing any code!)
        for pb in plugin_blobs:
            if downloads >= MAX_DOWNLOADS_PER_RUN:
                break
            path = pb["path"]
            furl = f"{raw_base}/{urllib.parse.quote(path, safe='/')}"
            raw = http_get(furl, accept_json=False, max_bytes=MAX_PLUGIN_BYTES)
            downloads += 1
            if not raw:
                continue
            try:
                text = raw.decode("utf-8")
            except UnicodeDecodeError:
                continue
            meta = extract_python_meta(text)
            if not looks_like_extera_plugin(text, meta):
                continue

            fname_base = os.path.splitext(os.path.basename(path))[0]
            pid = sanitize_id(str(meta.get("id") or ""), fname_base)
            pname = clean_str(meta.get("name") or fname_base, 80)
            pver = clean_str(meta.get("version") or "1.0.0", 32)
            sha256 = hashlib.sha256(raw).hexdigest()
            size = len(raw)

            entry = {
                "id": pid,
                "name": pname,
                "version": pver,
                "file": furl,
                "sha256": sha256,
                "size": size,
            }
            desc = clean_str(meta.get("description") or info.get("description") or f"From {fn}", 240)
            if desc:
                entry["description"] = desc
            author = clean_str(meta.get("author") or owner, 64)
            if author:
                entry["author"] = author
                for handle in re.findall(r"@([A-Za-z][A-Za-z0-9_]{4,31})", author):
                    if "plugin" in handle.lower():
                        channels.add(handle)
            pdir_base = f"{raw_base}/{urllib.parse.quote(path.rsplit('/', 1)[0] + '/' if '/' in path else '', safe='/')}"
            icon = normalize_icon(meta.get("icon"), pdir_base) or owner_avatar
            if icon:
                entry["icon"] = icon
            cats = normalize_category(meta.get("category"))
            if cats:
                entry["category"] = cats
            reqs = normalize_requirements(meta.get("requirements"))
            if reqs:
                entry["requirements"] = reqs
            app_v = clean_str(meta.get("app_version") or meta.get("min_version"), 32)
            if app_v:
                entry["app_version"] = app_v
            sdk_v = clean_str(meta.get("sdk_version"), 32)
            if sdk_v:
                entry["sdk_version"] = sdk_v
            upd = pushed_at[:10] if pushed_at else dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d")
            entry["updated_at"] = upd

            consider_entry(entry, from_index=False, stars=stars, updated_at=upd)
            repo_count += 1

        if repo_count > 0:
            repos_with_plugins += 1
            scanned_sources.append({
                "repo": fn,
                "stars": stars,
                "updated_at": pushed_at[:10],
                "plugins_found": repo_count,
                "had_index": bool(index_paths),
            })
            print(f"[ok] {fn} (stars={stars}): {repo_count} plugin(s)")

    # Sort highest quality / stars / newest first
    ranked_plugins = [
        item[1]
        for item in sorted(
            entries_by_id.values(),
            key=lambda pair: (-pair[0][0], -pair[0][1], pair[1]["name"].lower()),
        )
    ]

    now_iso = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = {
        "schema": 1,
        "name": "Telegator Unified Plugins",
        "description": f"Auto-updated catalog aggregating {len(ranked_plugins)} public exteraGram/Telegator plugins from {repos_with_plugins} GitHub repositories.",
        "author": "expirt",
        "homepage": "https://github.com/expirt/telegator-plugins",
        "icon": "https://github.com/expirt.png?size=256",
        "updated_at": now_iso,
    }

    # Full unlimited catalog
    full_doc = dict(header, plugins=ranked_plugins)
    with open("extera-plugins-full.json", "w", encoding="utf-8") as f:
        json.dump(full_doc, f, ensure_ascii=False, separators=(",", ":"))

    # Compact catalog guaranteed under MAX_COMPACT_INDEX_BYTES (fits 1 MB client limit!)
    compact_plugins: list[dict[str, Any]] = []
    compact_doc = dict(header, plugins=compact_plugins)
    for p in ranked_plugins:
        compact_plugins.append(p)
        encoded = json.dumps(compact_doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(encoded) > MAX_COMPACT_INDEX_BYTES:
            compact_plugins.pop()
            break
    compact_doc["description"] = (
        f"Auto-updated catalog aggregating {len(compact_plugins)} of {len(ranked_plugins)} "
        f"public exteraGram/Telegator plugins from {repos_with_plugins} GitHub repositories."
    )
    compact_bytes = json.dumps(compact_doc, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open("extera-plugins.json", "wb") as f:
        f.write(compact_bytes)

    scanned_sources.sort(key=lambda s: (-s["stars"], -s["plugins_found"], s["repo"].lower()))
    with open("sources.json", "w", encoding="utf-8") as f:
        json.dump({"updated_at": now_iso, "repo_count": repos_with_plugins, "sources": scanned_sources}, f, indent=2, ensure_ascii=False)

    with open("channels.json", "w", encoding="utf-8") as f:
        json.dump({"updated_at": now_iso, "channels": sorted(channels, key=str.lower)}, f, indent=2, ensure_ascii=False)

    # Auto-generated README
    rows_md = "\n".join(
        f"| [{s['repo']}](https://github.com/{s['repo']}) | {s['stars']} | {s['plugins_found']} | {'yes' if s['had_index'] else 'no'} | {s['updated_at']} |"
        for s in scanned_sources[:60]
    )
    chan_md = "\n".join(f"- `@{c}` (`https://t.me/{c}`)" for c in sorted(channels, key=str.lower))
    readme = f"""# Telegator Unified Plugins Catalog

Auto-updated `extera-plugins.json` (schema v1) aggregator collecting public **exteraGram / exteraless / Telegator** `.plugin` files and `extera-plugins.json` indexes from across GitHub.

## Stats
- **Total unique plugins indexed:** `{len(ranked_plugins)}` (`{len(compact_plugins)}` in compact `extera-plugins.json`, `{len(compact_bytes):,} bytes`)
- **Full uncapped index:** [`extera-plugins-full.json`](./extera-plugins-full.json)
- **GitHub repositories with plugins:** `{repos_with_plugins}`
- **Last updated:** `{now_iso}`

## How to Use
Add this repository URL directly inside **Telegator → Plugins → Plugin Catalog** (or any exteraGram-compatible catalog reader):

```text
https://github.com/expirt/telegator-plugins
```

All entries point straight to the **original upstream GitHub file pinned to an immutable commit SHA**, with precomputed **SHA-256** and **byte size** verified by `NativePluginVerifier` before installation.

## Security Notice
Plugins are aggregated automatically from third-party public repositories and are **not manually audited**. Always inspect source code and/or run **AI Review** before installing third-party plugins.

## Top Indexed Repositories (up to 60 shown; see [`sources.json`](./sources.json))
| Repository | Stars | Plugins | Has `extera-plugins.json` | Updated |
| :--- | :---: | :---: | :---: | :---: |
{rows_md}

## Public Telegram Plugin Channels (`channels.json`)
Add these inside Plugin Catalog as public channel repos (no joining required):
{chan_md}
"""
    with open("README.md", "w", encoding="utf-8") as f:
        f.write(readme)

    print(f"[done] indexed {len(ranked_plugins)} plugins ({len(compact_plugins)} in compact extera-plugins.json, {len(compact_bytes)} B) from {repos_with_plugins} repos; {len(channels)} channels")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
