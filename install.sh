#!/usr/bin/env bash
# Один вход: скачать модуль и запустить интерактивный установщик PasarGuard.
set -euo pipefail
command -v python3 >/dev/null || { echo 'Нужен python3 (apt-get install python3).' >&2; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
if [[ -f "$HERE/install.py" && -f "$HERE/node/torrent-guard.sh" ]]; then
  exec python3 "$HERE/install.py" "$@"
fi
STAGE=$(mktemp -d)
trap 'rm -rf -- "$STAGE"' EXIT
python3 - "$STAGE" <<'PY'
import io, pathlib, sys, urllib.request, zipfile
root = pathlib.Path(sys.argv[1])
url = 'https://github.com/Atli4nikK/pasarguard-torrent-guard/archive/refs/heads/master.zip'
with urllib.request.urlopen(url, timeout=60) as response:
    archive = zipfile.ZipFile(io.BytesIO(response.read()))
prefix = 'pasarguard-torrent-guard-master/'
for name in ('install.py', 'panel/torrent_guard_core.py', 'node/torrent-guard.sh',
             'node/torrent-watch.py', 'node/watch.env.example'):
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(archive.read(prefix + name))
PY
python3 "$STAGE/install.py" "$@"
