"""Linux NFQUEUE adapter. Only the selected interface and hook are affected."""
import os
import re
import signal
import socket
import subprocess
import sys


def script(interface, direction, table, number):
    if not re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", interface):
        raise ValueError("Недопустимое имя интерфейса")
    if direction not in ("input", "output") or not 0 <= number <= 65535:
        raise ValueError("Проверьте направление и номер очереди")
    selector = "iifname" if direction == "input" else "oifname"
    return (f"create table ip {table}\n"
            f"add chain ip {table} inspect {{ type filter hook {direction} priority 0; policy accept; }}\n"
            f'add rule ip {table} inspect {selector} "{interface}" queue num {number} bypass\n')


def verdict(engine, pkt):
    try:
        action = engine.process(pkt.get_payload())
    except Exception as exc:
        print(f"Ошибка обработки: {exc}", file=sys.stderr)
        action = "deny"
    if action == "allow":
        pkt.accept()
    else:
        pkt.drop()


def run(engine, interface, direction, number):
    if not sys.platform.startswith("linux"):
        raise RuntimeError("Для режима live требуется Linux с NFQUEUE")
    from netfilterqueue import NetfilterQueue

    socket.if_nametoindex(interface)
    table = f"fwlab_{os.getpid()}"
    commands = script(interface, direction, table, number)
    queue = NetfilterQueue()
    reload_requested = False

    def request_reload(*_):
        nonlocal reload_requested
        reload_requested = True

    def handle(pkt):
        nonlocal reload_requested
        if reload_requested:
            reload_requested = False
            engine.reload()
        verdict(engine, pkt)

    def stop(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGHUP, request_reload)
    signal.signal(signal.SIGTERM, stop)
    queue.bind(number, handle)
    try:
        subprocess.run(["nft", "-f", "-"], input=commands, text=True, check=True)
        try:
            print(f"Активно: {interface} {direction}, PID {os.getpid()}, таблица {table}", flush=True)
            queue.run()
        finally:
            subprocess.run(["nft", "delete", "table", "ip", table], check=True)
    finally:
        queue.unbind()
