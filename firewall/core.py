"""IPv4 decoder and ordered access control. No OS dependencies."""
from collections import OrderedDict
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
import json
from pathlib import Path
from struct import unpack_from
from time import monotonic


@dataclass(frozen=True)
class Packet:
    src: IPv4Address
    dst: IPv4Address
    proto: str
    sport: int | None = None
    dport: int | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    flags: int | None = None


def decode(raw: bytes) -> Packet:
    if len(raw) < 20 or raw[0] >> 4 != 4:
        raise ValueError("ipv4")
    start = (raw[0] & 15) * 4
    size = unpack_from("!H", raw, 2)[0]
    if not 20 <= start <= size <= len(raw):
        raise ValueError("length")
    if unpack_from("!H", raw, 6)[0] & 0x3fff:
        raise ValueError("fragment")
    src, dst = IPv4Address(raw[12:16]), IPv4Address(raw[16:20])
    data = raw[start:size]
    if raw[9] == 6:
        if len(data) < 20 or not 20 <= (data[12] >> 4) * 4 <= len(data):
            raise ValueError("tcp")
        return Packet(src, dst, "TCP", *unpack_from("!HH", data), flags=data[13])
    if raw[9] == 17:
        if len(data) < 8 or unpack_from("!H", data, 4)[0] != len(data):
            raise ValueError("udp")
        return Packet(src, dst, "UDP", *unpack_from("!HH", data))
    if raw[9] == 1:
        if len(data) < 8:
            raise ValueError("icmp")
        return Packet(src, dst, "ICMP", icmp_type=data[0], icmp_code=data[1])
    return Packet(src, dst, f"IP-{raw[9]}")


def integer(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError(f"Ожидается число от {low} до {high}")
    return value


def unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"Повтор ключа {key}")
        result[key] = value
    return result


@dataclass(frozen=True)
class Rule:
    priority: int
    name: str
    action: str
    criteria: dict
    pps: int | None

    @classmethod
    def parse(cls, obj):
        required = {"name", "priority", "action"}
        optional = {"src", "dst", "sport", "dport", "proto", "icmp_type", "pps"}
        if not isinstance(obj, dict) or not required <= obj.keys() <= required | optional:
            raise ValueError(f"Неверные поля правила: {obj}")
        name = obj["name"]
        if not isinstance(name, str) or not name.strip() or name == "default":
            raise ValueError("Проверьте имя правила")
        if obj["action"] not in ("allow", "deny"):
            raise ValueError("Допустимы allow и deny")
        fields = {k: obj[k] for k in optional & obj.keys()}
        if "proto" in fields and fields["proto"] not in ("TCP", "UDP", "ICMP"):
            raise ValueError("Неизвестный протокол")
        for key in ("src", "dst"):
            if key in fields:
                if not isinstance(fields[key], str):
                    raise ValueError("IP или сеть должны быть строкой")
                fields[key] = IPv4Network(fields[key])
        for key in ("sport", "dport"):
            if key in fields:
                if fields.get("proto") not in ("TCP", "UDP"):
                    raise ValueError("Укажите TCP или UDP для порта")
                integer(fields[key], 0, 65535)
        if "icmp_type" in fields:
            if fields.get("proto") != "ICMP":
                raise ValueError("icmp_type требует ICMP")
            integer(fields["icmp_type"], 0, 255)
        if "pps" in fields:
            if obj["action"] != "allow":
                raise ValueError("Лимит применим к allow")
            integer(fields["pps"], 1, 1000000)
        limit = fields.pop("pps", None)
        return cls(integer(obj["priority"], 0, 999999), name, obj["action"], fields, limit)

    def matches(self, packet):
        for key, wanted in self.criteria.items():
            actual = getattr(packet, key)
            if isinstance(wanted, IPv4Network):
                if actual not in wanted:
                    return False
            elif actual != wanted:
                return False
        return True


class ACL:
    def __init__(self, config):
        if (not isinstance(config, dict) or config.keys() != {"rules", "default"}
                or config["default"] not in ("allow", "deny")
                or not isinstance(config["rules"], list)):
            raise ValueError("Нужны default (allow/deny) и список rules")
        self.default = config["default"]
        self.rules = sorted(map(Rule.parse, config["rules"]), key=lambda r: r.priority)
        for field in ("priority", "name"):
            if len({getattr(r, field) for r in self.rules}) != len(self.rules):
                raise ValueError(f"Повтор поля {field}")
        self.buckets = OrderedDict()

    @classmethod
    def load(cls, path):
        return cls(json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique))

    def decide(self, packet, now=None):
        for rule in self.rules:
            if not rule.matches(packet):
                continue
            if rule.pps:
                now = monotonic() if now is None else now
                key = (rule.name, packet.src)
                rate = rule.pps
                tokens, last = self.buckets.pop(key, (rate, now))
                tokens = min(rate, tokens + max(0, now - last) * rate)
                allowed = tokens >= 1
                self.buckets[key] = (tokens - int(allowed), now)
                if len(self.buckets) > 4096:
                    self.buckets.popitem(last=False)
                if not allowed:
                    return "deny", rule.name + "/limit"
            return rule.action, rule.name
        return self.default, "default"
