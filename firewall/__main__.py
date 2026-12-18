import argparse
from pathlib import Path
import subprocess
import sys

from .core import ACL
from .demo import demo, loopback
from .engine import Engine
from .live import run


def main():
    cli = argparse.ArgumentParser(description="Учебный файрвол IPv4")
    cli.add_argument("--rules", type=Path, default=Path("rules.json"))
    cli.add_argument("--log", type=Path, default=Path("events.jsonl"))
    modes = cli.add_subparsers(dest="mode", required=True)
    modes.add_parser("check", help="проверить JSON")
    modes.add_parser("demo", help="разобрать 8 тестовых пакетов")
    modes.add_parser("loopback", help="локальная проверка UDP")
    report = modes.add_parser("stats", help="HTML-отчёт по журналу")
    report.add_argument("output", type=Path)
    live = modes.add_parser("live", help="Linux / NFQUEUE")
    live.add_argument("interface")
    live.add_argument("--direction", choices=("input", "output"), default="input")
    live.add_argument("--queue", type=int, default=42)
    args = cli.parse_args()
    if args.mode == "check":
        acl = ACL.load(args.rules)
        print(f"Правил: {len(acl.rules)}, по умолчанию: {acl.default}")
        for rule in acl.rules:
            print(rule.priority, rule.action, rule.name)
        return
    if args.mode == "stats":
        from .stats import render
        render(args.log, args.output)
        return
    if args.log.resolve() == args.rules.resolve():
        raise ValueError("Укажите отдельный файл журнала")
    with args.log.open("a", encoding="utf-8") as log:
        engine = Engine(args.rules, log, args.mode)
        try:
            if args.mode == "live":
                run(engine, args.interface, args.direction, args.queue)
            elif args.mode == "demo":
                demo(engine)
            else:
                loopback(engine)
        except KeyboardInterrupt:
            pass
        print(f"Всего: {sum(engine.counts.values())}   allow: {engine.counts['allow']}   deny: {engine.counts['deny']}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, RuntimeError, ImportError, subprocess.CalledProcessError) as exc:
        sys.exit(f"Ошибка: {exc}")
