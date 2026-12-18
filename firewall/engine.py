"""Shared audit trail for raw packets and the local UDP experiment."""
from collections import Counter
from dataclasses import asdict
from datetime import datetime, timezone
import json
import sys

from .core import ACL, decode


class Engine:
    def __init__(self, path, log, mode):
        self.path, self.log, self.mode = path, log, mode
        self.acl = ACL.load(path)
        self.counts = Counter()

    def reload(self):
        try:
            self.acl = ACL.load(self.path)
        except (ValueError, OSError) as error:
            print(f"Сохранены прежние правила: {error}", file=sys.stderr)
            return False
        print(f"Загружено правил: {len(self.acl.rules)}", flush=True)
        return True

    def process(self, raw, now=None):
        try:
            packet = decode(raw)
        except ValueError as error:
            return self.record(None, "deny", "invalid/" + str(error))
        return self.evaluate(packet, now)

    def evaluate(self, packet, now=None):
        return self.record(packet, *self.acl.decide(packet, now))

    def record(self, packet, action, rule):
        event = dict(timestamp=datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                     mode=self.mode, action=action, rule=rule)
        if packet:
            event.update(asdict(packet))
        self.log.write(json.dumps(event, default=str, ensure_ascii=False) + "\n")
        self.log.flush()
        self.counts[action] += 1
        if packet:
            src, dst = str(packet.src), str(packet.dst)
            if packet.sport is not None:
                src += f":{packet.sport}"
                dst += f":{packet.dport}"
            print(f"{packet.proto:5} {src:21} -> {dst:21} {action:5} {rule}", flush=True)
        else:
            print("deny", rule, flush=True)
        return action
