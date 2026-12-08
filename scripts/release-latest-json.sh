#!/bin/bash
# Writes latest.json for the auto-updater from the assets of a GitHub release
# and uploads it to that release. Run it after both the macOS archive
# (scripts/release-macos.sh) and the Windows installers (the Windows
# workflow on the tag) are attached:
#
#   scripts/release-latest-json.sh v0.5.0
#
# The app checks
# https://github.com/hzkucuk/multigate-vpn/releases/latest/download/latest.json
# so the release must be published (not a draft) and marked latest.
set -euo pipefail

tag=${1:?usage: $0 vX.Y.Z}
repo=${REPO:-hzkucuk/multigate-vpn}
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

gh release view "$tag" --repo "$repo" --json assets,body,tagName,publishedAt >"$tmp/release.json"
gh release download "$tag" --repo "$repo" --pattern '*.sig' --dir "$tmp/sig"

python3 - "$repo" "$tmp" <<'PY'
import json, os, sys, datetime
repo, tmp = sys.argv[1], sys.argv[2]
rel = json.load(open(f"{tmp}/release.json"))
tag = rel["tagName"]
names = [a["name"] for a in rel["assets"]]

def pick(suffix):
    hits = [n for n in names if n.endswith(suffix)]
    if len(hits) != 1:
        sys.exit(f"expected one asset ending in {suffix!r}, found {hits}")
    sig = f"{tmp}/sig/{hits[0]}.sig"
    if not os.path.exists(sig):
        sys.exit(f"missing signature for {hits[0]}")
    return {
        "signature": open(sig).read().strip(),
        "url": f"https://github.com/{repo}/releases/download/{tag}/{hits[0]}",
    }

mac = pick(".app.tar.gz")  # universal: both architectures
platforms = {
    "darwin-aarch64": mac,
    "darwin-x86_64": mac,
    "windows-x86_64": pick("_x64-setup.exe"),
    "windows-aarch64": pick("_arm64-setup.exe"),
}
out = {
    "version": tag.lstrip("v"),
    "notes": rel.get("body") or "",
    "pub_date": (rel.get("publishedAt")
                 or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")),
    "platforms": platforms,
}
json.dump(out, open(f"{tmp}/latest.json", "w"), indent=2, ensure_ascii=False)
print(json.dumps({k: v["url"] for k, v in platforms.items()}, indent=2))
PY

gh release upload "$tag" "$tmp/latest.json" --clobber --repo "$repo"
echo "latest.json uploaded to $tag"
