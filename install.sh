#!/usr/bin/env bash
# Один вход: скачать модуль и запустить интерактивный установщик PasarGuard.
set -euo pipefail
command -v python3 >/dev/null || { echo 'Нужен python3 (apt-get install python3).' >&2; exit 1; }
NODE_ONLY=0
if [[ "${1:-}" == --node-only ]]; then NODE_ONLY=1; shift; fi
run_installer() {
  local root=$1; shift
  if (( NODE_ONLY )); then
    case " ${*} " in
      *' --help '*|*' -h '*) bash "$root/node/torrent-guard.sh" install --help; return ;;
    esac
    if command -v systemctl >/dev/null && systemctl is-active --quiet spaceguard-torrent-watch; then
      echo 'Установлен управляемый агент SpaceGuard; используйте его штатное обновление.' >&2
      return 1
    fi
    echo 'Установка только на эту ноду. Core config панели не меняется.'
    bash "$root/node/torrent-guard.sh" install "$@"
    bash "$root/node/torrent-guard.sh" check
    echo 'Для блокировки в Xray и определения пользователя настройте routing/sniffing/access-log в панели (README).'
  else
    python3 "$root/install.py" "$@"
  fi
}
HERE="$(cd "$(dirname "$0")" && pwd)"
if [[ -f "$HERE/install.py" && -f "$HERE/node/torrent-guard.sh" ]]; then
  run_installer "$HERE" "$@"
  exit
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
for name in ('install.py', 'LICENSE', 'README.md', 'panel/torrent_guard_core.py', 'node/torrent-guard.sh',
             'node/torrent-watch.py', 'node/watch.env.example'):
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(archive.read(prefix + name))
PY
run_installer "$STAGE" "$@"
