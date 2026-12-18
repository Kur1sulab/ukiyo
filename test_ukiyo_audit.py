"""Audit scripts follow the :root dark + [data-theme="light"] glass-* token contract."""
import importlib.util
import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
AUDIT = ROOT / "replay_ui" / "audit"


def load_audit(name):
    spec = importlib.util.spec_from_file_location(f"ukiyo_audit_{name}", AUDIT / f"{name}.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class GlassContrastAuditTests(unittest.TestCase):
    def test_gen_pairs_reads_root_dark_and_light_glass_tokens(self):
        gen = load_audit("gen_pairs")
        dark, light = gen.tokens("dark"), gen.tokens("light")
        self.assertEqual(dark["glass-bg"], "#0B0D12")
        self.assertEqual(light["glass-bg"], "#F6F7F9")
        self.assertEqual(dark["glass-text"], "#F2F4F8")
        self.assertEqual(light["glass-text"], "#111827")
        self.assertIn("glass-panel", dark)
        self.assertIn("glass-panel-strong", light)
        self.assertNotIn("panel-2", dark)
        self.assertNotIn("future", dark)
        dark_pairs = gen.build_pairs("dark")
        light_pairs = gen.build_pairs("light")
        self.assertEqual(len(dark_pairs), len(light_pairs))
        self.assertGreaterEqual(len(dark_pairs), 12)
        labels = " ".join(row[0] for row in dark_pairs)
        self.assertIn("text on bg", labels)
        self.assertIn("panel", labels)
        self.assertNotIn("tint", labels)
        self.assertNotIn("future", labels)
        for label, fg, bg, large in dark_pairs + light_pairs:
            self.assertRegex(fg, r"^#[0-9A-F]{6}$")
            self.assertRegex(bg, r"^#[0-9A-F]{6}$")
            self.assertIsInstance(large, bool)

    def test_committed_contrast_audit_is_current_and_all_gated_pairs_pass(self):
        gen = load_audit("gen_pairs")
        report = load_audit("contrast_report")
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            gen.main(out)
            report.main(out)
            for name in (
                "pairs-dark.txt", "pairs-light.txt",
                "contrast-dark.txt", "contrast-light.txt",
                "contrast-dark.md", "contrast-light.md",
            ):
                self.assertEqual((out / name).read_text(encoding="utf-8"),
                                 (AUDIT / name).read_text(encoding="utf-8"), name)
            for theme in ("dark", "light"):
                rows = report.parse_pairs(out / f"pairs-{theme}.txt")
                self.assertGreaterEqual(len(rows), 12)
                for row in rows:
                    need = 3.0 if row["large"] else 4.5
                    self.assertGreaterEqual(report.contrast(row["fg"], row["bg"]), need, row["label"])
                md = (out / f"contrast-{theme}.md").read_text(encoding="utf-8")
                self.assertIn("口径", md)
                self.assertIn("--glass-", md)
                self.assertNotIn("❌", md)
                self.assertNotIn("不达标", md)
                self.assertNotIn("panel-2", md)


class ReadabilityTypeScaleTests(unittest.TestCase):
    """克制可读性：最小标签字号、正文行高与原文块落在可读面上，不靠 11px 标签撑版式。"""

    def setUp(self):
        self.css = (ROOT / "replay_ui" / "replay.css").read_text(encoding="utf-8")

    def token_rem(self, name):
        match = re.search(rf"{re.escape(name)}:\s*([\d.]+)rem\s*;", self.css)
        self.assertIsNotNone(match, name)
        return float(match.group(1))

    def test_type_scale_floors(self):
        self.assertGreaterEqual(self.token_rem("--text-xs"), 0.75)
        self.assertGreaterEqual(self.token_rem("--text-sm"), 0.875)
        self.assertGreaterEqual(self.token_rem("--text-md"), 0.9375)
        self.assertLessEqual(self.token_rem("--text-lg"), 1.125)
        leading = re.search(r"--leading-body:\s*([\d.]+)\s*;", self.css)
        self.assertIsNotNone(leading)
        self.assertGreaterEqual(float(leading.group(1)), 1.6)

    def test_raw_text_uses_body_size_and_text_color(self):
        match = re.search(r"\.raw-text\s*\{([^}]*)\}", self.css, re.S)
        self.assertIsNotNone(match)
        block = match.group(1)
        self.assertIn("font-size: var(--text-md)", block)
        self.assertIn("color: var(--glass-text)", block)
        self.assertIn("background: var(--glass-panel-solid)", block)
        self.assertIn("overflow: auto", block)


if __name__ == "__main__":
    unittest.main()