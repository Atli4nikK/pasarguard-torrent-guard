#!/usr/bin/env bash
# torrent-guard на ноде PasarGuard: слой 3 (файрвол) + слой 2 (агент алертов).
#
#   bash torrent-guard.sh install   [--node NAME] [--tg-token TOKEN --tg-chat CHAT_ID] [--tg-api URL]
#                                   [--no-firewall] [--no-agent]
#   bash torrent-guard.sh check
#   bash torrent-guard.sh rules     # вывести правила без root и без применения
#   bash torrent-guard.sh uninstall
#
# Запускать на ноде от root, рядом должен лежать torrent-watch.py (вся папка node/ модуля).
# Повторный install безопасен: ничего не дублирует, только приводит к нужному виду.
#
# Схема:
#   клиент → Xray (слой 1: правила в core, ставит panel/torrent_guard_core.py)
#          → исходящий пакет → файрвол (слой 3: DROP пакетов с подписями BitTorrent/DHT,
#                                       копия пакета в NFLOG group 7 для агента)
#   агент torrent-watch (слой 2): access-лог Xray + NFLOG → кто качает → метрики Prometheus
#                                 и/или сообщение в Telegram
#
# Файрвол:
#   ufw включён   → блок между маркерами в /etc/ufw/before.rules (до правила ESTABLISHED),
#                   backup в /root/torrent-guard-backups/, проверка iptables-restore --test, откат
#                   при ошибке ufw reload;
#   ufw нет       → своя цепочка iptables TORRENT_GUARD, подключается первой в OUTPUT;
#                   восстанавливается после перезагрузки unit-ом torrent-guard-firewall.
# Только IPv4. Чужие правила не трогаются.
#
# Требования: Debian/Ubuntu, root, python3 ≥ 3.8, iptables с модулями string/u32/comment/hashlimit/NFLOG
# (наличие проверяется до применения). node exporter не обязателен.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
LIB=/usr/local/lib/torrent-guard
CONF_DIR=/etc/torrent-guard
ENV_FILE=$CONF_DIR/watch.env
BACKUPS=/root/torrent-guard-backups
WATCH_UNIT=torrent-guard-watch.service
FW_UNIT=torrent-guard-firewall.service
CHAIN=TORRENT_GUARD
PROM_DIR=/var/lib/prometheus/node-exporter
PROM_FILE=$PROM_DIR/spaceguard_torrent.prom

# TCP-подписи в первых 300 байтах, DHT/LSD — 2048. Ключ (sg-tg:<key>) по ним агент понимает,
# что именно поймано (DHT, трекер, рукопожатие).
TORRENT_SIGNATURES=("|13426974546f7272656e742070726f746f636f6c|" "1:q13:announce_peer" "1:q9:get_peers" "1:q9:find_node" "1:q4:ping" "info_hash=" "peer_id=" "1:q3:get" "1:q3:put" "1:q17:sample_infohashes" "1:rd" "BT-SEARCH * HTTP/1.1")
TORRENT_SIG_KEYS=(bt announce getpeers findnode ping infohash peerid dhtget dhtput dhtsample dhtreply lsd)
# IPv4: IHL вычисляется из пакета; не читаем payload не первых фрагментов.
TORRENT_DHT_U32="4&0x1FFF=0&&0>>22&0x3C@8>>24=0x64"
# BEP 15: UDP длиной >=24 (заголовок+16), magic, action=connect и полный transaction_id.
TORRENT_UDP_CONNECT_U32="4&0x1FFF=0&&0>>22&0x3C@4>>16=24:65535&&0>>22&0x3C@8=0x417&&0>>22&0x3C@12=0x27101980&&0>>22&0x3C@16=0&&0>>22&0x3C@20=0:0xFFFFFFFF"
# uTP DATA: без extensions либо одна extension bits (8 bytes); handshake строго в начале данных.
TORRENT_UTP_U32="4&0x1FFF=0&&0>>22&0x3C@4>>16=48:65535&&0>>22&0x3C@8>>16=0x0100&&0>>22&0x3C@28=0x13426974&&0>>22&0x3C@32=0x546F7272&&0>>22&0x3C@36=0x656E7420&&0>>22&0x3C@40=0x70726F74&&0>>22&0x3C@44=0x6F636F6C"
TORRENT_UTP_EXT_U32="4&0x1FFF=0&&0>>22&0x3C@4>>16=58:65535&&0>>22&0x3C@8>>16=0x0102&&0>>22&0x3C@28>>16=8&&0>>22&0x3C@38=0x13426974&&0>>22&0x3C@42=0x546F7272&&0>>22&0x3C@46=0x656E7420&&0>>22&0x3C@50=0x70726F74&&0>>22&0x3C@54=0x6F636F6C"
TORRENT_RULE_COUNT=$((${#TORRENT_SIGNATURES[@]} + 3))
NFLOG_GROUP=7  # = TORRENT_WATCH_NFLOG_GROUP агента
BEGIN_MARK="# BEGIN torrent-guard module"
END_MARK="# END torrent-guard"

log() { printf '\n== %s\n' "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

MODE="${1:-}"; shift || true
NODE="" TG_TOKEN="" TG_CHAT="" TG_API="" FIREWALL=1 AGENT=1
while [[ $# -gt 0 ]]; do
  case "$1" in
    --node) NODE="$2"; shift ;;
    --tg-token) TG_TOKEN="$2"; shift ;;
    --tg-chat) TG_CHAT="$2"; shift ;;
    --tg-api) TG_API="$2"; shift ;;
    --no-firewall) FIREWALL=0 ;;
    --no-agent) AGENT=0 ;;
    -h|--help) sed -n '2,30p' "$0"; exit 0 ;;
    *) die "неизвестный аргумент: $1" ;;
  esac
  shift
done

ufw_active() { command -v ufw >/dev/null && ufw status 2>/dev/null | head -1 | grep -q 'Status: active'; }

# Правила для одной цепочки: перед каждым DROP — NFLOG (агенту: кто, куда, что за торрент).
# hashlimit: не больше 1 копии на dst:port в минуту и 120/мин на подпись — без потока событий.
# Один matcher используется для NFLOG и DROP: логирование ограничено, блокировка — нет.
torrent_guard_rules_for() { # CHAIN NFLOG_GROUP
  local chain=$1 group=$2 i s k m
  for i in "${!TORRENT_SIGNATURES[@]}" udpconnect utpdata utpext; do
    if [[ "$i" == udpconnect || "$i" == utpdata || "$i" == utpext ]]; then
      k=$i
      case "$i" in
        udpconnect) s=$TORRENT_UDP_CONNECT_U32 ;;
        utpdata) s=$TORRENT_UTP_U32 ;;
        utpext) s=$TORRENT_UTP_EXT_U32 ;;
      esac
      m="-p udp -m u32 --u32 \"$s\""
    else
      s=${TORRENT_SIGNATURES[$i]}; k=${TORRENT_SIG_KEYS[$i]}
      case "$k" in
        bt) m="-p tcp -m string --algo kmp --from 0 --to 300 --hex-string \"$s\"" ;;
        announce|getpeers|findnode|ping|dhtget|dhtput|dhtsample|dhtreply)
          m="-p udp -m u32 --u32 \"$TORRENT_DHT_U32\" -m string --algo kmp --from 28 --to 2048 --string \"$s\""
          local message_type=q
          [[ "$k" == dhtreply ]] && message_type=r
          m+=" -m string --algo kmp --from 28 --to 2048 --string \"1:y1:$message_type\" -m string --algo kmp --from 28 --to 2048 --string \"2:id20:\""
          m+=" -m string --algo kmp --from 28 --to 2048 --string \"1:t\""
          case "$k" in
            announce|getpeers) m+=" -m string --algo kmp --from 28 --to 2048 --string \"9:info_hash20:\"" ;;
            findnode|dhtget|dhtsample) m+=" -m string --algo kmp --from 28 --to 2048 --string \"6:target20:\"" ;;
            dhtput) m+=" -m string --algo kmp --from 28 --to 2048 --string \"5:token\" -m string --algo kmp --from 28 --to 2048 --string \"1:v\"" ;;
          esac
          ;;
        lsd)
          m="-p udp -m u32 --u32 \"4&0x1FFF=0&&0>>22&0x3C@8=0x42542D53\" -m string --algo kmp --from 28 --to 2048 --string \"$s\""
          m+=" -m string --algo kmp --from 28 --to 2048 --string \"Host: \" -m string --algo kmp --from 28 --to 2048 --string \"Port: \" -m string --algo kmp --from 28 --to 2048 --string \"Infohash: \""
          ;;
        *) m="-p tcp -m string --algo kmp --from 0 --to 300 --string \"$s\"" ;;
      esac
    fi
    m+=" -m comment --comment \"sg-tg:$k\""
    printf -- '-A %s %s -m hashlimit --hashlimit-upto 1/min --hashlimit-burst 1 --hashlimit-mode dstip,dstport --hashlimit-name sgtg_%s -m limit --limit 120/min --limit-burst 120 -j NFLOG --nflog-group %s --nflog-prefix "sg-tg:%s" --nflog-size 1024\n' "$chain" "$m" "$k" "$group" "$k"
    printf -- '-A %s %s -j DROP\n' "$chain" "$m"
  done
}

rules_for() { torrent_guard_rules_for "$1" "$NFLOG_GROUP"; }

# access-лог Xray: каталог данных pg-node или /tmp внутри контейнера (как пишет модуль)
find_access_log() { ls /var/lib/*/xray-access.log /proc/[0-9]*/root/tmp/xray-access.log 2>/dev/null | head -1; }

live_drops() {
  local chain=$CHAIN
  if ufw_active; then chain=ufw-before-output; fi
  iptables -S "$chain" 2>/dev/null | grep -E -- '--comment "?sg-tg:' | grep -c -- '-j DROP' || true
}

previous_drops() {
  local chain=$CHAIN
  if ufw_active; then chain=ufw-before-output; fi
  iptables -S "$chain" 2>/dev/null | grep -E -- '--comment "?sg-tg:(bt|announce|getpeers|findnode|ping|infohash|peerid|udpconnect)"? ' | grep -c -- '-j DROP' || true
}

# Старый комплект из шести сигнатур ещё защищает ноду, но требует обновления.
legacy_drops() {
  local chain=$CHAIN
  if ufw_active; then chain=ufw-before-output; fi
  iptables -S "$chain" 2>/dev/null | awk '
    /-m string/ && /-j DROP/ {drops++}
    /-m string/ && /-j NFLOG/ && /--nflog-prefix[[:space:]]+"?sg-tg:/ {logs++}
    END {print (drops < logs ? drops : logs)+0}' || true
}

# ------------------------------------------------------------------ слой 3: ufw

fw_ufw_install() {
  local f=/etc/ufw/before.rules want cur tmp bak
  [[ -f "$f" ]] || die "$f не найден"
  grep -q '^# End required lines' "$f" || die "$f: нет маркера '# End required lines'"
  want="$BEGIN_MARK"$'\n'"$(rules_for ufw-before-output)"$'\n'"$END_MARK"
  # текущий блок между маркерами (awk index — без regex, маркеры могут содержать спецсимволы)
  cur=$(B="$BEGIN_MARK" E="$END_MARK" awk '
    index($0, ENVIRON["B"]) == 1 {on=1}
    on {print}
    on && index($0, ENVIRON["E"]) == 1 {on=0}' "$f")
  if [[ "$cur" == "$want" ]] && (( $(live_drops) >= TORRENT_RULE_COUNT )); then
    echo "ufw: уже применено"; return
  fi
  install -d -m 700 "$BACKUPS"
  bak=$BACKUPS/before.rules.$(date +%Y%m%d-%H%M%S)
  cp -a "$f" "$bak"
  tmp=$(mktemp)
  # убрать прежний блок и вставить актуальный сразу после маркера ufw
  TG_BLOCK="$want" B="$BEGIN_MARK" E="$END_MARK" awk '
    index($0, ENVIRON["B"]) == 1 {skip=1; next}
    skip && index($0, ENVIRON["E"]) == 1 {skip=0; next}
    skip {next}
    {print}
    /^# End required lines/ {print ENVIRON["TG_BLOCK"]}
  ' "$f" >"$tmp"
  if ! iptables-restore --test <"$tmp" >/dev/null 2>&1; then
    rm -f "$tmp"; die "новый before.rules не проходит iptables-restore --test (файл не изменён)"
  fi
  install -m 640 "$tmp" "$f"; rm -f "$tmp"
  if ! ufw reload >/dev/null; then
    cp -a "$bak" "$f"; ufw reload >/dev/null || true
    die "ufw reload не прошёл — восстановлен $bak"
  fi
  echo "ufw: применено, правил DROP: $(live_drops); backup $bak"
}

fw_ufw_remove() {
  local f=/etc/ufw/before.rules bak
  [[ -f "$f" ]] && grep -qF "$BEGIN_MARK" "$f" || return 0
  install -d -m 700 "$BACKUPS"
  bak=$BACKUPS/before.rules.$(date +%Y%m%d-%H%M%S)
  cp -a "$f" "$bak"
  B="$BEGIN_MARK" E="$END_MARK" awk '
    index($0, ENVIRON["B"]) == 1 {skip=1; next}
    skip && index($0, ENVIRON["E"]) == 1 {skip=0; next}
    !skip {print}' "$bak" >"$f"
  ufw_active && ufw reload >/dev/null
  echo "ufw: блок удалён; backup $bak"
}

# ------------------------------------------------------------------ слой 3: iptables без ufw

fw_chain_install() {
  local rules bak
  rules=$(printf '*filter\n:%s - [0:0]\n-F %s\n' "$CHAIN" "$CHAIN"; rules_for "$CHAIN"; echo COMMIT)
  # Проверка до записи файлов и изменения цепочки, в том числе наличия xt_u32.
  if ! printf '%s\n' "$rules" | iptables-restore --test --noflush; then
    die "правила не проходят iptables-restore --test (файрвол и файлы не изменены)"
  fi
  bak="$BACKUPS/firewall.$(date +%Y%m%d-%H%M%S)-$$"
  install -d -m 700 "$bak"
  # Сохраняем только свою цепочку: откат не должен перетирать чужой filter table.
  if iptables -S "$CHAIN" >"$bak/chain.rules" 2>/dev/null; then
    {
      printf '*filter\n:%s - [0:0]\n-F %s\n' "$CHAIN" "$CHAIN"
      sed '/^-N /d' "$bak/chain.rules"
      echo COMMIT
    } >"$bak/restore.rules"
  else
    touch "$bak/chain.absent"
  fi
  [[ ! -f "$LIB/firewall.sh" ]] || cp -a "$LIB/firewall.sh" "$bak/firewall.sh"
  [[ ! -f /etc/systemd/system/$FW_UNIT ]] || cp -a "/etc/systemd/system/$FW_UNIT" "$bak/firewall.service"
  install -d -m 755 "$LIB"
  {
    echo '#!/usr/bin/env bash'
    echo "# Сгенерировано torrent-guard.sh. Цепочка $CHAIN первой в OUTPUT."
    echo 'set -e'
    # --noflush сохраняет чужие цепочки; собственную меняем одной транзакцией.
    echo "iptables-restore --test --noflush <<'TORRENT_GUARD_RULES'"
    printf '%s\n' "$rules"
    echo TORRENT_GUARD_RULES
    echo "iptables-restore --noflush <<'TORRENT_GUARD_RULES'"
    printf '%s\n' "$rules"
    echo TORRENT_GUARD_RULES
    echo "iptables -C OUTPUT -j $CHAIN 2>/dev/null || iptables -I OUTPUT 1 -j $CHAIN"
  } >"$LIB/firewall.sh"
  chmod 750 "$LIB/firewall.sh"
  cat >/etc/systemd/system/$FW_UNIT <<EOF
[Unit]
Description=torrent-guard: iptables chain $CHAIN (BitTorrent/DHT signatures)
After=network-pre.target
Before=network.target
[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=$LIB/firewall.sh
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable $FW_UNIT >/dev/null 2>&1
  systemctl restart $FW_UNIT
  echo "iptables: цепочка $CHAIN, правил DROP: $(live_drops); backup $bak"
}

fw_chain_remove() {
  if [[ -f /etc/systemd/system/$FW_UNIT ]]; then
    systemctl disable --now $FW_UNIT >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/$FW_UNIT; systemctl daemon-reload
  fi
  while iptables -D OUTPUT -j $CHAIN 2>/dev/null; do :; done
  iptables -F $CHAIN 2>/dev/null && iptables -X $CHAIN 2>/dev/null && echo "iptables: цепочка $CHAIN удалена" || true
  rm -f "$LIB/firewall.sh"
}

# ------------------------------------------------------------------ слой 2: агент

set_env() { # set_env KEY VALUE — заменить или дописать строку в $ENV_FILE
  local k=$1 v=$2
  if grep -q "^$k=" "$ENV_FILE"; then
    KV="$k=$v" awk -v k="$k" 'index($0, k"=") == 1 {print ENVIRON["KV"]; next} {print}' "$ENV_FILE" >"$ENV_FILE.tmp"
    mv "$ENV_FILE.tmp" "$ENV_FILE"
  else
    echo "$k=$v" >>"$ENV_FILE"
  fi
}

agent_install() {
  [[ -f "$HERE/torrent-watch.py" ]] || die "$HERE/torrent-watch.py не найден"
  command -v python3 >/dev/null || die "нужен python3"
  install -d -m 755 "$LIB" "$PROM_DIR"
  install -d -m 700 "$CONF_DIR"
  install -m 755 "$HERE/torrent-watch.py" "$LIB/torrent-watch.py"
  if [[ ! -f "$ENV_FILE" ]]; then
    install -m 600 "$HERE/watch.env.example" "$ENV_FILE"
    set_env TORRENT_WATCH_NODE "$(hostname -s)"
  fi
  chmod 600 "$ENV_FILE"
  [[ -n "$NODE" ]] && set_env TORRENT_WATCH_NODE "$NODE"
  [[ -n "$TG_TOKEN" ]] && set_env TORRENT_WATCH_TG_TOKEN "$TG_TOKEN"
  [[ -n "$TG_CHAT" ]] && set_env TORRENT_WATCH_TG_CHAT "$TG_CHAT"
  [[ -n "$TG_API" ]] && set_env TORRENT_WATCH_TG_API "$TG_API"
  cat >/etc/systemd/system/$WATCH_UNIT <<EOF
[Unit]
Description=torrent-guard: watch Xray access log + NFLOG, alerts
After=docker.service
[Service]
EnvironmentFile=$ENV_FILE
ExecStart=/usr/bin/python3 $LIB/torrent-watch.py
Restart=always
RestartSec=10
Nice=10
MemoryMax=256M
[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable $WATCH_UNIT >/dev/null 2>&1
  systemctl restart $WATCH_UNIT
  echo "агент: $(systemctl is-active $WATCH_UNIT), настройки $ENV_FILE"
  [[ -n "$(find_access_log)" ]] \
    || echo "  access-лога Xray пока нет — примените слой 1 (panel/torrent_guard_core.py --apply)"
}

agent_remove() {
  if [[ -f /etc/systemd/system/$WATCH_UNIT ]]; then
    systemctl disable --now $WATCH_UNIT >/dev/null 2>&1 || true
    rm -f /etc/systemd/system/$WATCH_UNIT; systemctl daemon-reload
  fi
  rm -f "$LIB/torrent-watch.py" "$PROM_FILE"
  echo "агент удалён (настройки $ENV_FILE оставлены — удалите вручную, если не нужны)"
}

# ------------------------------------------------------------------ check

FAILS=0; WARNS=0
pass() { printf '  PASS  %-30s %s\n' "$1" "${2:-}"; }
warn() { printf '  WARN  %-30s %s\n' "$1" "${2:-}"; WARNS=$((WARNS + 1)); }
fail() { printf '  FAIL  %-30s %s\n' "$1" "${2:-}"; FAILS=$((FAILS + 1)); }

run_check() {
  log "torrent-guard check"
  local n; n=$(live_drops)
  if (( n >= TORRENT_RULE_COUNT )); then
    pass "файрвол (слой 3)" "$n правил DROP"
  elif (( n == 8 && $(previous_drops) == 8 || n == 0 && $(legacy_drops) >= 6 )); then
    warn "файрвол (слой 3)" "legacy: старые сигнатуры, запустите install для обновления"
  else
    fail "файрвол (слой 3)" "правил DROP: $n — запустите install"
  fi
  systemctl is-active --quiet $WATCH_UNIT && pass "агент (слой 2)" \
    || fail "агент (слой 2)" "$WATCH_UNIT не запущен"
  local al; al=$(find_access_log)
  [[ -n "$al" ]] && pass "access-лог Xray" "$al" \
    || warn "access-лог Xray" "нет — слой 1 не применён к core этой ноды"
  grep -q '^spaceguard_torrent_watch_up{.*} 1$' "$PROM_FILE" 2>/dev/null && pass "агент читает лог" \
    || warn "агент читает лог" "spaceguard_torrent_watch_up != 1"
  if [[ -f "$ENV_FILE" ]] && grep -q '^TORRENT_WATCH_TG_TOKEN=.\+' "$ENV_FILE" && grep -q '^TORRENT_WATCH_TG_CHAT=.\+' "$ENV_FILE"; then
    pass "алерты в Telegram" "включены"
  else
    warn "алерты в Telegram" "выключены (только метрики)"
  fi
  echo; echo "итого: FAIL=$FAILS WARN=$WARNS"
  (( FAILS == 0 ))
}

[[ "$MODE" == rules || "${EUID:-$(id -u)}" -eq 0 ]] || die "запускать от root"
case "$MODE" in
  rules) rules_for "$CHAIN" ;;
  install)
    if (( FIREWALL )); then
      log "слой 3: файрвол"
      if ufw_active; then fw_ufw_install; else fw_chain_install; fi
    fi
    if (( AGENT )); then log "слой 2: агент"; agent_install; fi
    run_check || true
    ;;
  check) run_check ;;
  uninstall)
    log "удаление"
    agent_remove
    fw_ufw_remove
    fw_chain_remove
    ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
