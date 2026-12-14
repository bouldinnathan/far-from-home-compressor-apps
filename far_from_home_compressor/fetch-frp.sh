#!/bin/sh
set -eu

version=0.72.1
case "$(uname -m)" in
    x86_64)
        arch=amd64
        digest=2cd1ea94ad059d457d52a74a5346fa7807ed196187405e834f5547df20ee4394
        ;;
    aarch64)
        arch=arm64
        digest=3e871c34999cc25a20078fe3ccd3e58c6bdd339abe7a07320c5431cb08f0ce2d
        ;;
    *) printf 'Unsupported relay architecture.\n' >&2; exit 1 ;;
esac

component=$1
case "$component" in frpc|frps) ;; *) exit 2 ;; esac
target=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
archive="frp_${version}_linux_${arch}"
python3 - "$version" "$archive" "$work/archive.tar.gz" <<'PY'
import shutil
import sys
import urllib.request

version, archive, destination = sys.argv[1:]
url = f"https://github.com/fatedier/frp/releases/download/v{version}/{archive}.tar.gz"
with urllib.request.urlopen(url, timeout=45) as response, open(destination, "wb") as output:
    shutil.copyfileobj(response, output)
PY
printf '%s  %s\n' "$digest" "$work/archive.tar.gz" | sha256sum -c -
tar -xf "$work/archive.tar.gz" -C "$work" "$archive/$component"
install -m 0755 "$work/$archive/$component" "$target/$component"
