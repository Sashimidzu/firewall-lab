"""Static, self-contained view of the most recent JSONL events."""
from collections import Counter, deque
from html import escape
import json
from pathlib import Path
from string import Template


def endpoint(row, side):
    addr = row.get(side, "-")
    port = row.get(side[0] + "port")
    return str(addr) if port is None else f"{addr}:{port}"


def render(log, output):
    if output.suffix.lower() != ".html" or output.resolve() == log.resolve():
        raise ValueError("Выберите отдельный файл .html")
    modes = {"demo": "Тестовые пакеты", "live": "Linux / NFQUEUE", "loopback": "Локальный UDP"}
    counts, protocols = Counter(), Counter()
    seen_modes, dates = set(), set()
    recent = deque(maxlen=100)
    with log.open(encoding="utf-8") as stream:
        for index, line in enumerate(stream, 1):
            entry = json.loads(line)
            if not isinstance(entry, dict) or entry.get("action") not in ("allow", "deny"):
                raise ValueError(f"Некорректная запись {index}")
            seen_modes.add(str(entry.get("mode")))
            dates.add(str(entry.get("timestamp", ""))[:10])
            counts[entry["action"]] += 1
            proto = entry.get("proto", "-")
            protocols[proto] += 1
            cells = [str(entry.get("timestamp", ""))[11:23], proto, endpoint(entry, "src"),
                     endpoint(entry, "dst"), entry.get("rule", "-"), entry["action"].upper()]
            row = "".join(f"<td>{escape(str(value))}</td>" for value in cells)
            recent.append(f'<tr class="{entry["action"]}">{row}</tr>')
    total = sum(counts.values())
    if not total:
        raise ValueError("Журнал пуст")
    title = modes.get(next(iter(seen_modes)), "Журнал IPv4") if len(seen_modes) == 1 else "Все режимы"
    date = min(dates) if len(dates) == 1 else f"{min(dates)} / {max(dates)}"
    bars = "".join(f'<div>{escape(p)} <b>{n}</b><i style="width:{100*n/total:.2f}%"></i></div>'
                   for p, n in protocols.items())
    template = Path(__file__).with_name("stats.html").read_text(encoding="utf-8")
    output.write_text(Template(template).substitute(
        total=total, allowed=counts["allow"], denied=counts["deny"], title=title,
        date=escape(date), rows="".join(recent),
        bars=bars, shown=len(recent)), encoding="utf-8")
    print(output)
