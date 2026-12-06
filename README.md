# torrent-guard — защита нод PasarGuard от торрентов

Собственный код — **AGPL-3.0-only**, см. `LICENSE`.
Copyright (c) 2026 Ilya Koldyrkaev. Прежние MIT-версии сохраняют прежние разрешения.

Блокирует распознанный BitTorrent на VPN-нодах и сообщает админу о признаках
торрент-активности: **на какой ноде**, **что обнаружено** (DHT, трекер, info_hash)
и **какой пользователь**, если его удалось определить по access-логу.

Работает с официальной [PasarGuard](https://github.com/PasarGuard) без патчей.
Зависимости: Python 3.8+ (только стандартная библиотека), iptables. Docker,
Prometheus и node exporter не обязательны.

## Как устроено

Три слоя. Каждый следующий ловит то, что пропустил предыдущий:

```
клиент ──► Xray на ноде ──────────────────► интернет
            │ слой 1: routing core config
            │   bittorrent → blackhole TORRENT
            │   публичные трекеры → blackhole BLOCK
            ▼
          исходящий пакет ──► слой 3: iptables/ufw
                                DROP пакетов с подписями BitTorrent/DHT
                                копия пакета → NFLOG group 7
                                      │
          access-лог Xray ────────────┤
                                      ▼
                         слой 2: агент torrent-watch
                           кто отправил (сопоставление с access-логом)
                           что это (DHT / трекер / скачивание, info_hash)
                              │                     │
                              ▼                     ▼
                       сообщение в Telegram   метрики Prometheus
```

| Слой | Где | Файл модуля |
|---|---|---|
| 1. Правила Xray | core config в панели (через API) | `panel/torrent_guard_core.py` |
| 2. Агент алертов | systemd на каждой ноде | `node/torrent-watch.py` |
| 3. Файрвол | ufw или iptables на каждой ноде | `node/torrent-guard.sh` |

Банов нет, только блокировка и алерт. Банить по IP ненадёжно: за nginx/Reality
в логе `127.0.0.1`, у мобильных операторов один IP на тысячи абонентов.

## Требования

- Панель: официальная PasarGuard, логин и пароль админа.
- Машина, с которой ставится слой 1: Python 3.8+ и доступ к адресу панели (подойдёт сама панель).
- Каждая нода: официальная `pg-node`, доступ root, Debian/Ubuntu, `python3` и `iptables`
  (на Debian/Ubuntu обычно уже стоят), `git` или возможность скопировать папку через `scp`.
- Для расширенных правил нужны kernel matches `string`, `u32`, `comment`, `hashlimit`
  и target `NFLOG`. Перед применением выполняется `iptables-restore --test`.
  Если `xt_u32` отсутствует, установка останавливается до изменения правил.
- Для алертов в Telegram: бот и chat id.
  - Токен — у [@BotFather](https://t.me/BotFather), команда `/newbot`.
  - Chat id — напишите боту любое сообщение и откройте
    `https://api.telegram.org/bot<ТОКЕН>/getUpdates`, число в `"chat":{"id":...}`.
    Для группы: добавьте бота в группу, id будет отрицательным.

## Установка

### Одной командой

Запустите с Linux/macOS, откуда доступны HTTPS панели и root SSH всех выбранных
нод (Debian/Ubuntu, Docker с host networking, systemd, Python 3 и iptables).
На машине запуска нужны `curl`, `python3`, `ssh`. Данные SpaceGuard не требуются.

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Atli4nikK/pasarguard-torrent-guard/master/install.sh)
```

Установщик спросит адрес и администратора панели (пароль скрыт), SSH-адрес/порт
каждой ноды, покажет изменения и запросит подтверждение. По умолчанию выбираются
все core с активными нодами; только конкретный core: добавьте `--core 1` к команде
`bash`. Допускается несколько `--core`. Проверка SSH host key сохраняется;
ключи и пароли SSH использует штатный клиент. SSH-сервер сверяется с API_KEY ноды.

Сначала проверяются все выбранные ноды и поддержка kernel matches. Затем ставятся
firewall/агенты на все ноды каждого core, сохраняется backup core и применяется
routing/sniffing/access-log. Существующий абсолютный путь access-лога сохраняется;
если журнала нет, используется `/tmp/xray-access.log` внутри контейнера. Агент
получает явный путь к этому журналу. Проверяются связь нод и свежие метрики чтения.

Изменение sniffing/log вызывает короткий перезапуск Xray. Отключённые ноды
пропускаются; если активная нода core недоступна, установка останавливается.
При сбое после изменения core установщик пробует восстановить изменённые core.
Установленные firewall/агенты при этом остаются: установка может быть частичной,
это не общий транзакционный откат всех серверов. Повторный запуск допустим.
Backup core и приватные журналы ошибок — `./torrent-guard-backups/` на машине
запуска, backup firewall — на нодах. Ручной откат core — через `--restore`
панельного скрипта, как ниже. Telegram настраивается дополнительно в
`/etc/torrent-guard/watch.env`; без него остаются блокировка и метрики.

Новые ноды устанавливаются повторным запуском того же установщика. На чистом
VPS отсутствующие зависимости нужно установить заранее. Установщик не патчит
панель/Node/Xray и не меняет версию ядра.

### Только одна нода, без доступа к панели

Запустите **на самой ноде под root**:

```bash
bash <(curl -fsSL https://raw.githubusercontent.com/Atli4nikK/pasarguard-torrent-guard/master/install.sh) --node-only
```

Установятся firewall и агент только на этом сервере, затем запустится `check`.
Не нужны логин панели и SSH к другим нодам. Xray не перезапускается, его версия
и core config не меняются. Требования ноды те же: Debian/Ubuntu, root, systemd,
Python 3, iptables с нужными matches; Xray должен использовать host networking.
Имя для метрик можно задать аргументом `--node my-node` после `--node-only`;
без него используется hostname. Повторный запуск обновляет компоненты.

Firewall блокирует совпавшие сигнатуры и без настройки панели. Для штатного
правила BitTorrent в Xray и определения пользователя нужен настроенный core:
routing, sniffing и access-log (шаг 1 ниже). Если core уже настроен, повторять
этот шаг не нужно. При отсутствии лога `check` покажет WARN: это не полная
установка всех трёх слоёв. Настройки Telegram — `/etc/torrent-guard/watch.env`.
Изменение общего core через панель затрагивает все его ноды; `--node-only`
самостоятельно таких изменений не делает.

### Отдельные шаги вручную

Порядок: сначала шаг 1 (один раз на панель), потом шаг 2 на каждой ноде.

Безопасный просмотр правил, без root и без применения:

```bash
bash node/torrent-guard.sh rules
```

```bash
git clone https://github.com/Atli4nikK/pasarguard-torrent-guard.git
cd pasarguard-torrent-guard
```

### 1. Слой 1: правила в core config (один раз, с любой машины с доступом к API панели)

```bash
export PASARGUARD_URL=https://panel.example.com
export PASARGUARD_USERNAME=admin
export PASARGUARD_PASSWORD='...'

python3 panel/torrent_guard_core.py                    # план: что изменится в каждом core
python3 panel/torrent_guard_core.py --core 1 --apply   # применить к core 1
```

- Номер core и его ноды видны в первой строке плана: `core 1 main [de-1(connected), ...]`.
  Применить ко всем сразу: `--all --apply`.
- Перед записью исходный core сохраняется в `./torrent-guard-backups/` (права 0600:
  внутри приватные ключи Reality). Откат: `--restore torrent-guard-backups/core-1-....json`.
- Правка routing применяется вживую. Включение sniffing и access-лога перезапускает Xray
  на нодах этого core, у клиентов будет короткий обрыв. Только routing, без рестарта:
  `--no-sniffing --access-log none`.
- Журнал соединений Xray пишется в `/tmp/xray-access.log` **внутри контейнера** ноды.
  `/tmp` есть в контейнере любой ноды, с каким бы `--name` её ни ставили, поэтому один core
  можно отдавать нодам с разными именами. Агент на хосте читает файл через
  `/proc/<pid>/root/tmp/`.
- Журнал обнуляет агент (шаг 2), когда файл больше 32 МБ. **Поставьте агент на все ноды
  core**: без него журнал растёт без ограничений. Не нужен журнал — `--access-log none`
  (блокировка работает, но не будет известно, кто качал).
- Свой путь: `--access-log /путь/в/контейнере`. Каталог должен существовать на **каждой**
  ноде core, иначе Xray там не запустится.

### 2. Слои 2 и 3: на каждой ноде (root)

На ноде под root:

```bash
git clone https://github.com/Atli4nikK/pasarguard-torrent-guard.git
bash pasarguard-torrent-guard/node/torrent-guard.sh install \
     --tg-token 123456:ABC... --tg-chat 111222333     # без --tg-* — только метрики
```

Без `git` на ноде — скопируйте папку со своей машины:
`scp -r node/ root@NODE:/root/torrent-guard/`, затем `bash /root/torrent-guard/torrent-guard.sh install ...`.

В конце `install` сам запускает проверку, все строки должны быть `PASS`.
Xray и нода не перезапускаются, клиенты ничего не замечают.

- Если ufw включён, правила встают блоком в `/etc/ufw/before.rules` (backup в
  `/root/torrent-guard-backups/`). Если ufw нет, создаётся своя цепочка `TORRENT_GUARD`
  в OUTPUT и unit `torrent-guard-firewall`, который поднимает её после перезагрузки.
- Агент: unit `torrent-guard-watch`, настройки в `/etc/torrent-guard/watch.env`
  (описание полей — `node/watch.env.example`).
- Нода в РФ, где Telegram API недоступен: `--tg-api https://ваш-прокси-telegram-api`.
  Или не задавайте Telegram и забирайте метрики в свой Prometheus.

### Новая нода

- Нода подключена к core, к которому шаг 1 уже применён: **на панели ничего делать не надо**.
  Панель сама отправит ноде конфиг с правилами. Выполните на ноде только шаг 2.
- Нода на новом core: шаг 1 для этого core (`--core N --apply`), затем шаг 2 на ноде.
- Если `check` на ноде пишет `WARN access-лог Xray`, к core этой ноды не применён шаг 1
  или нода ещё не получила новый конфиг (проверьте, что она `connected` в панели).

### Проверка и удаление

```bash
bash torrent-guard.sh check       # PASS/WARN/FAIL по каждому слою
bash torrent-guard.sh uninstall   # убирает правила и агент; backup остаются
```

## Remnawave

Firewall и агент не зависят от API PasarGuard. Их можно использовать на Remnawave
с Xray и `network_mode: host`, как в [официальной инструкции Node](https://docs.rw/install/remnawave-node/).
Однако полный сценарий на живом Remnawave пока не проверен: это ручное подключение,
а не готовая интеграция панели.

- `panel/torrent_guard_core.py` работает только с PasarGuard. В Remnawave правила
  blackhole/routing для `protocol: ["bittorrent"]`, sniffing и access-log надо
  добавить в Config Profile средствами Remnawave, сохранив собственные правила.
- Установить слой ноды обычной командой `node/torrent-guard.sh install --node ИМЯ`.
  Для журнала по примеру Remnawave указать в `/etc/torrent-guard/watch.env`:
  `TORRENT_WATCH_GLOB=/var/log/remnanode/access.log`, затем перезапустить только
  `torrent-guard-watch`. Каталог лога должен быть доступен на хосте через bind mount.
  Сохранить настроенную ротацию; проверить метрики и распознавание email
  пользователя в настоящем access-логе. Shell-команда `check` пока ищет лог в
  стандартных каталогах PasarGuard и для своего пути может выдать WARN;
  фактическое чтение проверять по свежей метрике `spaceguard_torrent_watch_up = 1`.
- Для IPv4 используется OUTPUT на хосте. Docker bridge, удалённый egress и IPv6
  этим вариантом не покрыты. Автоматического изменения Remnawave API здесь нет.

Модуль не расширяет обработчик `protocol: ["bittorrent"]` в Xray. Дополнительные
DHT/UDP-tracker проверки выполняет firewall; атрибуция пользователя зависит от
access-лога. Это отличается от патча ядра и не гарантирует блокировку любого
зашифрованного или замаскированного BitTorrent-трафика.

## Пример алерта

```
🧲 Торрент на ноде
Пользователь: 42.alice
Нода: de-1
Вход: VLESS TCP REALITY
IP: 203.0.113.7
Срабатываний: 18 (через ufw, xray)
Что: DHT-поиск раздающих ×15, запрос к трекеру ×3
Трекеры: tracker.example.org
Торренты: 3f1c…
```

Пользователь — `email` из access-лога Xray (в PasarGuard это `<id>.<username>`).
О каждом пользователе не чаще раза в час (`TORRENT_WATCH_TG_COOLDOWN`).

## Метрики (textfile node exporter)

| Метрика | Что |
|---|---|
| `spaceguard_torrent_events_total{node,user,inbound,ip,via}` | срабатывания по пользователю (`via=xray\|ufw`) |
| `spaceguard_torrent_last_event_seconds{...}` | время последнего срабатывания |
| `spaceguard_torrent_detail_total{node,user,kind,tracker,info_hash}` | что именно (`kind=dht\|tracker\|peer`) |
| `spaceguard_torrent_target_total{node,user,kind,proto,dst,port,host}` | куда шёл трафик: адрес назначения, порт и домен `host` (Host трекера или домен из access-лога Xray), если известен |
| `spaceguard_torrent_unattributed_total{node,sig}` | дропы, для которых пользователь не найден |
| `spaceguard_torrent_watch_up{node}` | 1 — агент читает access-лог |

Файл: `/var/lib/prometheus/node-exporter/spaceguard_torrent.prom`. Node exporter
подхватит его с флагом `--collector.textfile.directory=/var/lib/prometheus/node-exporter`.

## Что не ловится

- Полностью шифрованный peer-трафик BitTorrent (MSE/PE), в том числе с заранее
  известными пирами. Блокировка DHT и трекеров не гарантирует остановку любой загрузки.
- HTTPS-трекеры на слое 3: TLS скрывает содержимое. Их режет слой 1 по домену.
- UDP-сессии Hysteria2 Xray часто не пишет в access-лог. Такие дропы попадают в
  `unattributed`: торрент заблокирован, но пользователь не определён.
- Только IPv4 на слое 3.

## Расширенные правила (2026-12-03)

Пятнадцать проверок, перед каждым DROP — ограниченный NFLOG:

- BitTorrent TCP: бинарный префикс `0x13` + `BitTorrent protocol`, а не эти слова
  в произвольной странице.
- DHT UDP: `ping`, `find_node`, `get_peers`, `announce_peer`, `get`, `put`,
  `sample_infohashes` и ответы `y=r` с node id. Проверяются начало
  словаря в UDP payload, bencode-поля query/type/id/transaction и обязательные
  маркеры аргументов метода. Окно поиска — первые 2048 байт IP-пакета, вместо 300.
  Это сигнатурная проверка, не полный bencode-parser.
- uTP DATA: версия 1, бинарный BitTorrent handshake строго в начале данных.
  Поддержаны заголовок без extensions и одна extension bits длиной 8 байт.
  Другие цепочки extensions не разбираются. Смещения учитывают IPv4 options.
- LSD: UDP начинается с `BT-S`, содержит `BT-SEARCH * HTTP/1.1` и поля
  `Host`, `Port`, `Infohash`. Значения полей полностью не валидируются.
- HTTP-трекеры: прежние сигнатуры `info_hash=` и `peer_id=`, теперь только TCP.
  Эта эвристика может совпасть с другим plaintext HTTP-запросом; она не доказывает
  скачивание. TLS она не расшифровывает.
- UDP-трекер [BEP 15](https://www.bittorrent.org/beps/bep_0015.html): connect-запрос
  с полным 16-байтовым заголовком, фиксированным protocol_id и action=0 в начале
  payload. Смещение учитывает IPv4 options. Не первые IP-фрагменты исключены.
  Announce/scrape с кешированным connection_id не блокируются по одним числовым
  полям: такие совпадения ненадёжны для обычного UDP. При connect нет info_hash
  и домена трекера — агент их не выдумывает.

Правило `protocol: ["bittorrent"]` в конфиге Xray не расширяется: новые проверки
работают отдельно в firewall. DHT-пакеты и обращения к трекеру — признаки протокола,
а не доказательство скачивания файла; автоматических банов модуль не вводит.

Повторная установка без ufw заменяет только `TORRENT_GUARD` через
`iptables-restore --noflush` и не очищает чужие цепочки. Перед изменением сохраняются
собственная цепочка/скрипт/unit в `/root/torrent-guard-backups/firewall.*`.
Для отката существующей цепочки: вернуть сохранённые скрипт/unit и применить
`iptables-restore --noflush < restore.rules`; исходный OUTPUT jump остаётся прежним.
Если `chain.absent` указывает на первую установку — удалить только добавленный
jump OUTPUT и собственную цепочку, как делает `uninstall`.
Для ufw остаётся адресный backup `before.rules` и восстановление с `ufw reload`.

Старые профили из шести или восьми проверок отображаются в `check` как WARN `legacy`,
частично применённый новый — как FAIL. Это позволяет проверить ноду до обновления.

Пробелы относительно парсера форка остаются: DHT errors, полностью кодированные
HTTP-параметры, произвольные uTP extensions, поля за пределами окна, сборка
TCP-потока и IPv6. Нельзя считать совпадение сигнатур полной проверкой протокола
или доказательством скачивания. Новые правила не расшифровывают MSE/HTTPS.

## Проверки разработки

Проверка настоящего iptables пакетами — только в отдельном контейнере:

```bash
docker build -f tests/Dockerfile -t torrent-guard-test .
docker run --rm --network none --cap-add NET_ADMIN torrent-guard-test
```

Сценарий отказывается запускаться вне контейнера с единственным интерфейсом `lo`.
Он не запускает агент/алерты, не использует настройки реальных нод. Проверены
79 случаев: connect с IPv4 options, DHT с разным порядком полей и полями после
300 байт, новые запросы/ответы, uTP DATA с двумя видами заголовка, LSD, HTTP/BitTorrent,
обрезанные/неподходящие заголовки, STUN/TURN/DTLS/RTP/QUIC/DNS-подобные пакеты,
не первые фрагменты, повторная установка и сохранность чужой цепочки. Отказ
зависимостей не очищает уже работающую цепочку. Это не замена тесту полноценных
игр и звонков на согласованном пилоте. Docker нужен только для этого теста.

### Сравнение через Xray: без guard / с guard

`tests/proxy_sandbox.py` прогоняет TCP, UDP, DNS, BT handshake, uTP SYN,
DHT ping и UDP tracker connect через настоящий SOCKS → VLESS/TCP → Xray.
Сначала проверяется штатное правило `bittorrent → TORRENT`, затем то же ядро
с firewall torrent-guard. Обычный трафик проверяется до и после BT-пакетов.
Назначение — контролируемый echo-сервер внутри контейнера. Firewall применяется
только к UID тестового сервера, чтобы не блокировать тестовый клиент до Xray.
При блокировке проверяются также журнал `TORRENT` или счётчик DROP и отсутствие
пакета у echo-сервера: один timeout не засчитывается как успешная блокировка.

Нужен исполняемый официальный Xray **26.11.9** на машине запуска Docker:

```bash
docker build -f tests/Dockerfile -t torrent-guard-test .
docker run --rm --network none --cap-add NET_ADMIN \
  -e TORRENT_GUARD_PROXY_SANDBOX=1 -v /absolute/path/to/xray:/xray:ro \
  --entrypoint python torrent-guard-test tests/proxy_sandbox.py
```

Здесь DNS локальный. Для настоящего UDP DNS к `8.8.8.8` запустить отдельный
одноразовый контейнер с `--network bridge` и добавить `--real-dns` после имени
Python-скрипта. Host networking и production-конфиги использовать нельзя.
Внешний DNS должен быть доступен из Docker; его timeout будет ошибкой контроля,
а не подтверждением работы защиты. В тесте нет настоящей раздачи, ключей
пользователей, Telegram-агента, TLS/REALITY/Hysteria2. Он проверяет перечисленные
пакеты через VLESS/TCP и не доказывает равенство охвата с форком.
