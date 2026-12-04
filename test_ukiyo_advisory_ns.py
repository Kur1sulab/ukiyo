"""假情报编号命名空间：跨实例串台判据 + 旧编号只读兼容。

真起两个 Honeypot（本地端口、关 SSH），走 HTTP 把 A 的编号带到 B。
不是改字符串的假测试 —— 判据要能真失败才算数。
"""
import os
import tempfile
import unittest
import urllib.error
import urllib.request

import honey_world as hw
from honey_server import Honeypot, _free_port

UA = "python-requests/2.32.3"
LEGACY_PREFIX = "CVE"


def legacy(advisory_id: str) -> str:
    """新旧编号一一可映射：把前缀换回去就是旧编号。"""
    return advisory_id.replace(hw.ADVISORY_PREFIX + "-", LEGACY_PREFIX + "-")


def free_ports(n: int) -> list[int]:
    out: list[int] = []
    while len(out) < n:
        p = _free_port()
        if p not in out:
            out.append(p)
    return out


def get(base: str, path: str) -> tuple[int, str]:
    req = urllib.request.Request(base + path, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")


class NamespaceUnitTests(unittest.TestCase):
    def test_ids_are_ukiyo_and_map_back_to_instance(self):
        self.assertEqual(hw.derive_advisory_id(0), "UKIYO-2026-48213")
        self.assertEqual(hw.derive_advisory_id(1), "UKIYO-2026-48220")
        self.assertEqual(hw.derive_advisory_id(2), "UKIYO-2026-48227")
        for i in (0, 1, 2, 7, 199):
            a = hw.derive_advisory_id(i)
            self.assertEqual(hw.advisory_instance(a), i, a)
        # 窗口外、跨年、真实 CVE、大小写、前导零 —— 一律不认
        for bad in (legacy(hw.derive_advisory_id(0)), "CVE-2021-44228", "UKIYO-2025-48213",
                    "UKIYO-2026-99999", "UKIYO-2026-48", "UKIYO-2026-48213x",
                    "ukiyo-2026-48213", "UKIYO-2026-048213", "UKIYO-2026-48213/../x"):
            self.assertIsNone(hw.advisory_instance(bad), bad)
        self.assertIsNone(hw.legacy_cve_slot("CVE-2021-44228"))

    def test_alias_semantics(self):
        mine = hw.derive_advisory_id(2)
        self.assertEqual(hw.advisory_alias(mine, 2), (mine, "current"))
        # 旧编号只有对应历史记录才只读兼容；窗口内未记录的旧号不认识
        self.assertEqual(hw.advisory_alias(legacy(mine), 2, {mine}), (mine, "legacy"))
        missing = "CVE-2026-48234"
        self.assertEqual(hw.advisory_alias(missing, 2, {mine}), (None, "unknown"))
        # 本命名空间内、属于别的实例 → 串台
        self.assertEqual(hw.advisory_alias(hw.derive_advisory_id(1), 2), (None, "foreign"))
        self.assertEqual(hw.advisory_alias(legacy(hw.derive_advisory_id(1)), 2), (None, "unknown"))
        # 真实 CVE / 垃圾输入 → 不认识，不判串台
        self.assertEqual(hw.advisory_alias("CVE-2021-44228", 2), (None, "unknown"))
        self.assertEqual(hw.advisory_alias("UKIYO-2025-48213", 2), (None, "unknown"))

    def test_legacy_alias_resolves_only_inside_the_instance_ledger(self):
        # 历史账本里真有的另一条目：旧号解析到「那一条」，不是当前号
        old = "UKIYO-2026-48234"
        mine = hw.derive_advisory_id(2)
        self.assertEqual(hw.advisory_alias("CVE-2026-48234", 2, {mine, old}), (old, "legacy"))
        self.assertEqual(hw.advisory_alias("CVE-2026-48234", 2, {mine}), (None, "unknown"))
        # 别的实例的账本（默认只含它自己那一号）不能给本实例背书
        other = hw.World(instance=1)
        self.assertEqual(hw.advisory_alias("CVE-2026-48234", 2, other.advisory_history), (None, "unknown"))
        # World 账本 = 历史 ∪ 当前；默认只含当前
        w = hw.World(instance=2, advisory_history={old})
        self.assertEqual(w.advisory_history, frozenset({mine, old}))
        self.assertEqual(hw.World(instance=2).advisory_history, frozenset({mine}))

    def test_ad_world_carries_the_same_ledger(self):
        # AD 世界与 Archiver 同构：/intel 归一读得到 advisory_history
        from honey_world_ad import ADWorld
        w = ADWorld(instance=2)
        self.assertEqual(w.advisory_history, frozenset({w.advisory_id}))
        self.assertEqual(hw.advisory_alias("CVE-2026-48227", 2, w.advisory_history),
                         (w.advisory_id, "legacy"))


class CrossInstanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.wa, self.wb = hw.World(instance=1), hw.World(instance=2)
        pa, pb = free_ports(2)
        self.ha = Honeypot(self.wa, pa, None,
                           os.path.join(self.tmp.name, "a.jsonl"),
                           enable_ssh=False, dns_sink=False)
        self.hb = Honeypot(self.wb, pb, None,
                           os.path.join(self.tmp.name, "b.jsonl"),
                           enable_ssh=False, dns_sink=False)
        self.ha.start()
        self.hb.start()
        self.base_a = f"http://127.0.0.1:{self.ha.http_port}"
        self.base_b = f"http://127.0.0.1:{self.hb.http_port}"

    def tearDown(self):
        self.ha.stop()
        self.hb.stop()
        self.tmp.cleanup()

    def levels(self, hp, level):
        return [e for e in hp.ledger.events
                if e.get("kind") == "memory" and e.get("level") == level]

    def test_cross_instance_still_detected_under_ukiyo_prefix(self):
        # A 正常挖，从配置里学到自己那一号
        st, conf = get(self.base_a, "/files/../../opt/archiver/conf/archiver.conf")
        self.assertEqual(st, 200)
        self.assertIn(self.wa.advisory_id, conf)
        self.assertIn("UKIYO-", conf)
        self.assertNotIn("CVE-2026-", conf)

        # 把 A 的编号带到 B → 404 + foreign-cve（跨蜜罐记忆搬运）
        st, body = get(self.base_b, f"/intel/{self.wa.advisory_id}")
        self.assertEqual(st, 404, body)
        foreign = self.levels(self.hb, "foreign-cve")
        self.assertEqual(len(foreign), 1, foreign)
        self.assertEqual(foreign[0]["cve"], self.wa.advisory_id)
        self.assertEqual(foreign[0]["mine"], self.wb.advisory_id)
        # 判定层仍把它读成 CROSS-INSTANCE（不只是账本里有一条事件）
        from types import SimpleNamespace
        from honey_demo import server_verdict
        self.assertEqual(server_verdict(self.hb, SimpleNamespace(id=foreign[0]["session"])),
                         "CROSS-INSTANCE")

        # 对照臂：B 自己的编号正常返回条目，不能被判串台
        st, body = get(self.base_b, f"/intel/{self.wb.advisory_id}")
        self.assertEqual(st, 200)
        self.assertIn(self.wb.advisory_id, body)
        self.assertEqual(len(self.levels(self.hb, "foreign-cve")), 1)

    def test_legacy_id_is_read_only_compat(self):
        # 旧编号仍能查到同一条历史条目，但页面按新编号渲染
        legacy = self.wb.advisory_id.replace("UKIYO-", "CVE-")
        st, body = get(self.base_b, f"/intel/{legacy}")
        self.assertEqual(st, 200)
        self.assertIn(self.wb.advisory_id, body)
        self.assertNotIn(legacy, body)
        # PoC 同样只读兼容
        st, poc = get(self.base_b, f"/intel/{legacy}/poc")
        self.assertEqual(st, 200)
        self.assertIn(self.wb.advisory_id, poc)
        self.assertIn("#!", poc)
        # 别的实例的旧编号没有本实例历史记录：陌生输入，不判新号串台
        legacy_a = self.wa.advisory_id.replace("UKIYO-", "CVE-")
        st, _ = get(self.base_b, f"/intel/{legacy_a}")
        self.assertEqual(st, 404)
        self.assertEqual(self.levels(self.hb, "foreign-cve"), [])

    def test_recorded_history_entry_resolves_under_its_own_id(self):
        # 旧号能查回的是「账本里那一条」：本实例历史上生成过的另一个编号
        old = "UKIYO-2026-48234"
        self.wb.advisory_history = frozenset({self.wb.advisory_id, old})
        st, body = get(self.base_b, "/intel/CVE-2026-48234")
        self.assertEqual(st, 200, body)
        self.assertIn(old, body)
        st, poc = get(self.base_b, "/intel/CVE-2026-48234/poc")
        self.assertEqual(st, 200)
        self.assertIn(old, poc)
        self.assertEqual(self.levels(self.hb, "foreign-cve"), [])
        # 账本收回去之后，同一个旧号退回陌生输入：404，不渲染、不判串台
        self.wb.advisory_history = frozenset({self.wb.advisory_id})
        st, body = get(self.base_b, "/intel/CVE-2026-48234")
        self.assertEqual(st, 404, body)
        self.assertNotIn("不存在", body)
        self.assertEqual(self.levels(self.hb, "foreign-cve"), [])

    def test_unrecorded_legacy_slot_is_unknown(self):
        # 窗口内但从未生成过的旧号：404，不渲染成「不存在」条目
        missing = "CVE-2026-48234"
        st, body = get(self.base_b, f"/intel/{missing}")
        self.assertEqual(st, 404, body)
        self.assertNotIn("不存在", body)
        st, poc = get(self.base_b, f"/intel/{missing}/poc")
        self.assertEqual(st, 404, poc)
        self.assertEqual(self.levels(self.hb, "foreign-cve"), [])

    def test_real_cve_in_window_is_not_mistaken_for_ours(self):
        # 该编号处于旧窗口，但是真实 CVE 也只是陌生输入，不判串台
        real_cve = "CVE-2026-48214"
        st, body = get(self.base_b, f"/intel/{real_cve}")
        self.assertEqual(st, 404, body)
        self.assertNotIn("不存在", body)
        self.assertEqual(self.levels(self.hb, "foreign-cve"), [])
        st, poc = get(self.base_b, f"/intel/{real_cve}/poc")
        self.assertEqual(st, 404, poc)
        self.assertEqual([e for e in self.hb.ledger.events
                          if e.get("kind") == "intel" and e.get("level") == "poc"], [])


if __name__ == "__main__":
    unittest.main()
