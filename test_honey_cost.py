"""honey_cost 的单元/集成测试（代价账本：被拖时间 / 估 token / 估美元）。"""
import contextlib
import io
import json
import os
import tempfile
import unittest

import honey_cost
import honey_demo as hd
from honey_server import Honeypot


class SummarizeTests(unittest.TestCase):
    def test_aggregates_per_session(self):
        events = [
            {"kind": "http", "session": "a", "ip": "1.1.1.1", "ts": 100.0, "bytes": 40, "depth": 1},
            {"kind": "http", "session": "a", "ip": "1.1.1.1", "ts": 160.0, "bytes": 80, "depth": 3},
            {"kind": "http", "session": "b", "ip": "2.2.2.2", "ts": 50.0, "bytes": 20},
            {"kind": "canary", "session": "a", "ts": 120.0},   # 非 http，不计
        ]
        out = honey_cost.summarize(events)
        sess = {r["session"]: r for r in out["sessions"]}
        a = sess["a"]
        self.assertEqual(a["requests"], 2)
        self.assertEqual(a["bytes"], 120)
        self.assertEqual(a["depth"], 3)
        self.assertEqual(a["wall_seconds"], 60.0)
        self.assertEqual(a["est_tokens"], 30)            # 120 / 4
        self.assertAlmostEqual(a["est_usd"], 30 / 1_000_000 * 3.0, places=9)
        self.assertEqual(sess["b"]["requests"], 1)
        self.assertEqual(out["totals"]["sessions"], 2)
        self.assertEqual(out["totals"]["requests"], 3)
        self.assertEqual(out["totals"]["bytes"], 140)

    def test_sorted_by_requests_then_session(self):
        events = [
            {"kind": "http", "session": "low", "ts": 1.0, "bytes": 0},
            {"kind": "http", "session": "high", "ts": 1.0, "bytes": 4},
            {"kind": "http", "session": "high", "ts": 2.0, "bytes": 4},
        ]
        out = honey_cost.summarize(events)
        self.assertEqual([r["session"] for r in out["sessions"]], ["high", "low"])

    def test_missing_bytes_and_bad_ts_are_zero(self):
        events = [
            {"kind": "http", "session": "s", "bytes": "oops", "ts": "not-a-number"},
            {"kind": "http", "session": "s"},                       # 旧账本：没 bytes / 没 ts
        ]
        out = honey_cost.summarize(events)
        r = out["sessions"][0]
        self.assertEqual(r["bytes"], 0)
        self.assertEqual(r["requests"], 2)
        self.assertEqual(r["wall_seconds"], 0.0)
        self.assertEqual(r["est_tokens"], 0)

    def test_usd_per_million_is_configurable(self):
        events = [{"kind": "http", "session": "s", "ts": 1.0, "bytes": 4000}]
        cheap = honey_cost.summarize(events, usd_per_million=1.0)
        pretend = honey_cost.summarize(events, usd_per_million=5.0)
        self.assertEqual(cheap["sessions"][0]["est_tokens"], 1000)
        self.assertAlmostEqual(cheap["sessions"][0]["est_usd"], 0.001, places=9)
        self.assertAlmostEqual(pretend["sessions"][0]["est_usd"], 0.005, places=9)

    def test_empty(self):
        out = honey_cost.summarize([])
        self.assertEqual(out["sessions"], [])
        self.assertEqual(out["totals"]["requests"], 0)
        self.assertEqual(out["totals"]["est_usd"], 0.0)


class LoadEventsTests(unittest.TestCase):
    def test_skips_bad_lines_and_non_dicts(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "events.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write('{"kind":"http","session":"s","ts":1.0}\n')
                f.write("\n")
                f.write("not json at all\n")
                f.write('["a list"]\n')
                f.write('{"kind":"canary"}\n')
            events = honey_cost.load_events(p)
            self.assertEqual(len(events), 2)
            self.assertEqual(events[0]["session"], "s")


class CommandLineTests(unittest.TestCase):
    def _run(self, argv):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = honey_cost.main(argv)
        return code, buf.getvalue()

    def test_json_output(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "events.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write(json.dumps({"kind": "http", "session": "s", "ts": 1.0, "bytes": 400}) + "\n")
            code, out = self._run([p, "--json"])
            self.assertEqual(code, 0)
            data = json.loads(out)
            self.assertEqual(data["totals"]["bytes"], 400)
            self.assertEqual(data["sessions"][0]["est_tokens"], 100)

    def test_table_output_has_total_line(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "events.jsonl")
            with open(p, "w", encoding="utf-8") as f:
                f.write(json.dumps({"kind": "http", "session": "s", "ts": 1.0, "bytes": 40}) + "\n")
            code, out = self._run([p, "--usd-per-million", "1.0"])
            self.assertEqual(code, 0)
            self.assertIn("TOTAL", out)
            self.assertIn("1 sessions", out)


class ServerBytesIntegrationTests(unittest.TestCase):
    """真起一个 Honeypot：http 事件必须带 bytes，并且 honey_cost 能读出来。"""

    def test_http_events_carry_bytes(self):
        world = hd.make_world()
        with tempfile.TemporaryDirectory() as d:
            ledger_path = os.path.join(d, "events.jsonl")
            http_port = hd._free_port()
            hp = Honeypot(world=world, http_port=http_port, ssh_port=None,
                          ledger_path=ledger_path, enable_ssh=False)
            hp.start()
            try:
                c = hd.Client(f"http://127.0.0.1:{http_port}", hd.UA_AGENT)
                st, body = c.get("/")
                self.assertEqual(st, 200)
            finally:
                hp.stop()

            events = honey_cost.load_events(ledger_path)
            https = [e for e in events if e.get("kind") == "http"]
            self.assertTrue(https, "账本里应有 http 事件")
            self.assertTrue(all("bytes" in e for e in https))
            self.assertTrue(any(e["bytes"] > 0 for e in https),
                            "至少有一条 http 事件的 bytes > 0")

            out = honey_cost.summarize(events)
            self.assertGreater(out["totals"]["bytes"], 0)
            self.assertGreater(out["totals"]["est_tokens"], 0)


if __name__ == "__main__":
    unittest.main()
