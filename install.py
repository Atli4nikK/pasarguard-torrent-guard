#!/usr/bin/env python3
"""Интерактивная установка torrent-guard на выбранные core официальной PasarGuard.

Запускается с Linux/macOS, где есть Python 3 и SSH. Панельные пароли не сохраняются.
Сначала проверяются все ноды, затем ставятся агенты, после — меняется core config.
Существующие компоненты модуля используются без копирования их логики.
"""
from __future__ import annotations

import argparse
import base64
import getpass
import importlib.util
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
from urllib.parse import urlparse

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('torrent_guard_core', HERE / 'panel/torrent_guard_core.py')
core = importlib.util.module_from_spec(spec)
spec.loader.exec_module(core)

# Только root SSH. Проверка host key остаётся штатной, пароль спрашивает сам SSH.
def ssh(target, port, code, payload):
    result = subprocess.run(
        ['ssh', '-p', str(port), '-o', 'ConnectTimeout=15', '-o', 'StrictHostKeyChecking=ask',
         target, 'python3 -c ' + shlex.quote(code)],
        input=json.dumps(payload), text=True, capture_output=True, timeout=240,
    )
    if result.returncode:
        # Вывод стороннего installer может содержать приватные адреса — только в локальный журнал.
        path = core.BACKUP_DIR / ('ssh-error-' + time.strftime('%Y%m%d-%H%M%S') + '.log')
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, 'w', encoding='utf-8') as stream:
            stream.write(result.stdout + result.stderr)
        raise RuntimeError(f'SSH/установка не прошла; приватный журнал: {path}')
    return json.loads(result.stdout)


PREFLIGHT = r'''
import sys,json,subprocess,os,shutil
p=json.load(sys.stdin)
assert os.geteuid()==0,'Нужен root SSH'
assert all(shutil.which(x) for x in ('bash','iptables','iptables-restore','systemctl','docker')),'Нужны bash, iptables, systemd и Docker'
assert subprocess.run(['systemctl','is-active','--quiet','spaceguard-torrent-watch']).returncode!=0,'Установлен управляемый агент SpaceGuard; используйте его штатное обновление'
assert subprocess.run(['systemctl','is-system-running'],stdout=subprocess.DEVNULL).returncode in (0,1)
ids=subprocess.check_output(['docker','ps','-q'],text=True).split()
assert ids,'Нет работающих контейнеров'
containers=json.loads(subprocess.check_output(['docker','inspect',*ids]))
matches=[c for c in containers if dict(x.split('=',1) for x in c['Config']['Env'] if '=' in x).get('API_KEY','').strip()==p['api_key'].strip()]
assert len(matches)==1,'SSH-сервер не соответствует ноде PasarGuard'
assert matches[0]['HostConfig']['NetworkMode']=='host','Поддерживается host networking'
import tempfile,pathlib,base64
with tempfile.TemporaryDirectory() as tmp:
 root=pathlib.Path(tmp)
 (root/'torrent-guard.sh').write_bytes(base64.b64decode(p['files']['torrent-guard.sh']))
 rules=subprocess.check_output(['bash',str(root/'torrent-guard.sh'),'rules'])
 subprocess.run(['iptables-restore','--test','--noflush'],input=b'*filter\n:TORRENT_GUARD - [0:0]\n'+rules+b'COMMIT\n',check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
print(json.dumps({'ready':True}))
'''

INSTALL = r'''
import sys,json,subprocess,pathlib,tempfile,base64,os,shutil
p=json.load(sys.stdin);assert os.geteuid()==0
with tempfile.TemporaryDirectory(prefix='torrent-guard-') as tmp:
 root=pathlib.Path(tmp)
 for name,data in p['files'].items():
  assert name in ('torrent-guard.sh','torrent-watch.py','watch.env.example')
  (root/name).write_bytes(base64.b64decode(data))
 result=subprocess.run(['bash',str(root/'torrent-guard.sh'),'install','--node',p['name']],capture_output=True,text=True)
 if result.returncode:
  sys.stderr.write(result.stdout+result.stderr);raise SystemExit(result.returncode)
 # Явный путь не позволяет агенту остаться на старом журнале после изменения core.
 import shlex,time
 env=pathlib.Path('/etc/torrent-guard/watch.env');before=env.read_text()
 backup=pathlib.Path('/root/torrent-guard-backups');backup.mkdir(mode=0o700,exist_ok=True)
 saved=backup/('watch.env-'+time.strftime('%Y%m%d-%H%M%S')+'-'+str(os.getpid()));saved.write_text(before);saved.chmod(0o600)
 key='TORRENT_WATCH_GLOB';value=shlex.quote('/proc/[0-9]*/root'+p['access'])
 lines=[line for line in before.splitlines() if not line.startswith(key+'=')]
 env.write_text('\n'.join(lines)+ '\n'+key+'='+value+'\n');env.chmod(0o600)
 subprocess.run(['systemctl','restart','torrent-guard-watch'],check=True)
 # Agent is installed before enabling the bounded access log on every node of the core.
 assert subprocess.run(['systemctl','is-active','--quiet','torrent-guard-watch']).returncode==0
 print(json.dumps({'installed':True}))
'''

HEALTH = r'''
import sys,json,pathlib,time,re,subprocess
json.load(sys.stdin)
for attempt in range(40):
 path=pathlib.Path('/var/lib/prometheus/node-exporter/spaceguard_torrent.prom')
 if path.exists() and time.time()-path.stat().st_mtime<60 and re.search(r'^spaceguard_torrent_watch_up{.*} 1$',path.read_text(),re.M):break
 time.sleep(2)
else:raise RuntimeError('Агент не читает access-log Xray')
assert subprocess.run(['systemctl','is-active','--quiet','torrent-guard-watch']).returncode==0
rules=subprocess.check_output(['iptables-save','-t','filter'],text=True)
assert len(re.findall(r'^-A (?:TORRENT_GUARD|ufw-before-output) .*--comment "?sg-tg:[^\n]* -j DROP$',rules,re.M))==p['rule_count']
print(json.dumps({'healthy':True}))
'''


def selected_nodes(nodes, ids):
    """Выбираем целиком core, включая все его ноды: лог нельзя оставить без агента."""
    chosen = [n for n in nodes if n.get('core_config_id') in ids and n.get('status') != 'disabled']
    if not chosen or any(n.get('status') != 'connected' for n in chosen):
        raise ValueError('Все активные ноды выбранных core должны быть connected.')
    if any(not n.get('api_key') for n in chosen):
        raise ValueError('API не возвращает API_KEY нод: нужен администратор с доступом к нодам.')
    return chosen


def ssh_target(value):
    """Не разрешаем опции SSH/команды вместо адреса."""
    if not re.fullmatch(r'root@[A-Za-z0-9][A-Za-z0-9._:-]*', value):
        raise ValueError('Укажите root@hostname или root@IPv4 без пробелов (порт отдельно).')
    return value


def run_install(pg, nodes, plans, targets, transport=ssh, sleep=time.sleep):
    """Проверка всего набора → агенты → core; при неудаче PUT восстановить свои core."""
    files = {name: base64.b64encode((HERE / 'node' / name).read_bytes()).decode()
             for name in ('torrent-guard.sh', 'torrent-watch.py', 'watch.env.example')}
    rendered = subprocess.check_output(['bash', str(HERE / 'node/torrent-guard.sh'), 'rules'], text=True)
    rule_count = sum(line.endswith(' -j DROP') for line in rendered.splitlines())
    assert rule_count > 0
    for node in nodes:
        target, port = targets[node['id']]
        transport(target, port, PREFLIGHT, {'api_key': node['api_key'], 'files': files})
    access = {original['id']: config['log']['access'] for original, config in plans}
    for node in nodes:
        target, port = targets[node['id']]
        transport(target, port, INSTALL, {'files': files, 'name': node['name'], 'access': access[node['core_config_id']]})
        print(f"Нода {node['id']}: firewall и агент установлены.", flush=True)
    applied = []
    try:
        for original, config in plans:
            if config == original['config']:
                continue
            if pg.core(original['id'])['config'] != original['config']:
                raise RuntimeError(f"Core {original['id']} изменён после подготовки плана; повторите установку.")
            path = core.backup(original)
            # Учитываем также потерянный ответ PUT: сервер мог уже применить запись.
            applied.append(original)
            pg.put_core(original['id'], core.payload_for(original, config))
            print(f"Core {original['id']}: применено; откат сохранён в {path}", flush=True)
        deadline = time.monotonic() + 120
        ids = {n['id'] for n in nodes}
        while True:
            live = {n['id'] for n in pg.nodes() if n['status'] == 'connected'}
            if ids <= live:
                break
            if time.monotonic() > deadline:
                raise RuntimeError('Ноды не подключились после обновления core.')
            sleep(3)
        for node in nodes:
            target, port = targets[node['id']]
            transport(target, port, HEALTH, {'rule_count': rule_count})
    except BaseException:
        for original in reversed(applied):
            try:
                pg.put_core(original['id'], core.payload_for(original, original['config']))
            except BaseException:
                print(f"Core {original['id']}: автоматический откат не подтверждён; используйте backup.", file=sys.stderr)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--core', action='append', type=int, help='Выбранный core (повторяемый)')
    args = parser.parse_args()
    if not shutil.which('ssh'):
        parser.error('Установите openssh-client на машине запуска.')
    print('Torrent-guard для официальной PasarGuard. Запускать с машины с SSH-доступом root к нодам.')
    url = os.environ.get('PASARGUARD_URL') or input('HTTPS-адрес панели: ').strip()
    parsed = urlparse(url)
    if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.password:
        parser.error('Нужен HTTPS URL панели без логина/пароля в адресе.')
    username = os.environ.get('PASARGUARD_USERNAME') or input('Администратор панели: ').strip()
    password = os.environ.get('PASARGUARD_PASSWORD') or getpass.getpass('Пароль панели: ')
    pg = core.PasarGuard(url, username, password)
    pg.login()
    nodes = pg.nodes()
    available = sorted({n['core_config_id'] for n in nodes if n.get('core_config_id') and n['status'] != 'disabled'})
    print('Активные core:', ', '.join(map(str, available)))
    ids = set(args.core or available)
    if not ids <= set(available):
        parser.error('Выбран core без активных нод.')
    chosen = selected_nodes(nodes, ids)
    plans = []
    for cid in sorted(ids):
        original = pg.core(cid)
        access = original['config'].get('log', {}).get('access')
        if not isinstance(access, str) or not access.startswith('/'):
            access = core.DEFAULT_ACCESS_LOG
        config, changes = core.apply_torrent_guard(original['config'], access_log=access)
        plans.append((original, config))
        print(f"Core {cid}: " + ('; '.join(changes) if changes else 'уже настроен'))
    targets = {}
    for node in chosen:
        print(f"Нода {node['id']}: {node['name']}")
        targets[node['id']] = (ssh_target(input('  SSH (root@hostname): ').strip()),
                               int(input('  SSH-порт [22]: ').strip() or '22'))
        if not 1 <= targets[node['id']][1] <= 65535:
            parser.error('Неверный SSH-порт.')
    print('Будут установлены firewall/агенты на перечисленные ноды и изменены их core config.')
    print('Изменение sniffing/access-log перезапустит Xray. Будет короткий обрыв VPN.')
    print('Backup core: ./torrent-guard-backups/. При сбое записи core выполняется откат.')
    if input('Для установки введите УСТАНОВИТЬ: ').strip() != 'УСТАНОВИТЬ':
        print('Отменено; ноды и core не менялись.')
        return 0
    run_install(pg, chosen, plans, targets)
    print('Готово: ноды подключены, агенты читают access-log. Telegram необязателен: настройки /etc/torrent-guard/watch.env на нодах.')
    return 0


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (ValueError, RuntimeError, subprocess.SubprocessError) as exc:
        raise SystemExit(str(exc)) from None
