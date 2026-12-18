from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from firewall.core import ACL, decode
from firewall.demo import demo, fixture
from firewall.engine import Engine
from firewall.live import script, verdict
from firewall.stats import render


class FirewallTests(unittest.TestCase):
    def setUp(self):
        self.log = StringIO()
        self.engine = Engine("rules.json", self.log, "test")
        self.acl = self.engine.acl
        for redirect in (redirect_stdout, redirect_stderr):
            context = redirect(StringIO())
            context.__enter__()
            self.addCleanup(context.__exit__, None, None, None)

    def test_tcp_syn(self):
        p = decode(fixture(6))
        self.assertEqual((p.flags, p.sport, p.dport, str(p.src)), (2, 51000, 443, "192.0.2.10"))

    def test_ip_options(self):
        raw = fixture(17)
        raw = b'\x46\0\0\x20' + raw[4:20] + bytes(4) + raw[20:]
        self.assertEqual(decode(raw).dport, 443)

    def test_quarantine_overrides_web(self):
        cfg = json.loads(Path("rules.json").read_text())
        cfg["rules"].reverse()
        self.assertEqual(ACL(cfg).decide(decode(fixture(6, src="192.0.2.99"))), ("deny", "quarantine"))

    def test_network_and_host(self):
        self.assertEqual(self.acl.decide(decode(fixture(6)))[0], "allow")
        for key in ("src", "dst"):
            self.assertEqual(self.acl.decide(decode(fixture(6, **{key: "203.0.113.1"})))[0], "deny")

    def test_udp_and_tcp_distinct(self):
        self.assertEqual(self.acl.decide(decode(fixture(17))), ("deny", "default"))

    def test_source_port(self):
        cfg = {"default": "allow", "rules": [
            dict(priority=1, action="deny", name="source", proto="UDP", sport=53)]}
        self.assertEqual(ACL(cfg).decide(decode(fixture(17, sport=53)))[0], "deny")
        self.assertEqual(ACL(cfg).decide(decode(fixture(17, sport=54)))[0], "allow")

    def test_rate_per_source_and_refill(self):
        p = decode(fixture(1))
        self.assertEqual((p.icmp_type, p.icmp_code), (8, 0))
        self.assertEqual([self.acl.decide(p, 0)[0] for _ in range(3)], ["allow", "allow", "deny"])
        self.assertEqual(self.acl.decide(decode(fixture(1, src="192.0.2.11")), 0)[0], "allow")
        self.assertEqual(self.acl.decide(p, .5)[0], "allow")

    def test_short_packets(self):
        for proto in (1, 6, 17):
            raw = fixture(proto)
            for i in range(len(raw)):
                with self.assertRaises(ValueError):
                    decode(raw[:i])

    def test_bad_headers(self):
        for proto, pos, value in [(6, 32, 0), (17, 25, 4), (1, 6, 32), (17, 7, 1), (6, 0, 100)]:
            raw = bytearray(fixture(proto))
            raw[pos] = value
            self.assertEqual(self.engine.process(bytes(raw)), "deny")
        self.assertEqual(self.log.getvalue().count("invalid/"), 5)

    def test_invalid_rules(self):
        for fields in [dict(proto="tcp"), dict(dport=80), dict(proto="UDP", sport=66000),
                       dict(src="oops"), dict(pps=True), dict(unknown=80), dict(icmp_type=8)]:
            with self.assertRaises(ValueError):
                ACL({"default": "deny", "rules": [dict(priority=1, name="r", action="allow", **fields)]})

    def test_duplicate_priorities(self):
        with self.assertRaises(ValueError):
            ACL({"default": "deny", "rules": [dict(priority=1, name=n, action="deny") for n in "ab"]})

    def test_reload(self):
        with TemporaryDirectory() as folder:
            path = Path(folder) / "rules.json"
            self.engine.path = path
            path.write_text('{"default":"allow","default":"deny","rules":[]}')
            self.assertFalse(self.engine.reload())
            self.assertIs(self.acl, self.engine.acl)
            path.write_text('{"default":"deny","rules":[]}')
            self.assertTrue(self.engine.reload())
            self.assertEqual(self.engine.process(fixture(6)), "deny")

    def test_log(self):
        demo(self.engine)
        rows = [json.loads(row) for row in self.log.getvalue().splitlines()]
        self.assertEqual([r["rule"] for r in rows], [
            "web", "quarantine", "no-telnet", "dns", "default", "echo", "echo", "echo/limit"])
        self.assertTrue({"timestamp", "src", "dst", "sport", "dport", "action"} <= rows[0].keys())
        self.assertEqual(self.engine.counts, {"allow": 4, "deny": 4})

    def test_verdict(self):
        for raw, action in [(fixture(6), "accept"), (fixture(6, dport=23), "drop"), (b"", "drop")]:
            pkt = Mock()
            pkt.get_payload.return_value = raw
            verdict(self.engine, pkt)
            getattr(pkt, action).assert_called_once()
            self.assertEqual(pkt.accept.call_count + pkt.drop.call_count, 1)

    def test_hook_scope(self):
        self.assertIn('iifname "lo" queue num 42', script("lo", "input", "test", 42))
        self.assertIn('oifname "lo"', script("lo", "output", "test", 42))
        with self.assertRaises(ValueError):
            script('lo"', "input", "test", 42)

    def test_dashboard(self):
        with TemporaryDirectory() as folder:
            log, output = Path(folder) / "events.jsonl", Path(folder) / "stats.html"
            demo(self.engine)
            log.write_text(self.log.getvalue().replace("web", "<tag>"))
            render(log, output)
            html = output.read_text()
            self.assertIn("&lt;tag&gt;", html)
            self.assertNotIn("<tag>", html)
            self.assertEqual(html.count('<tr class="deny">'), 4)
            self.assertEqual(html.count('<tr class="allow">'), 4)
