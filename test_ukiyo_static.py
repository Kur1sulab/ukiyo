"""Honey replay static whitelist must match replay_ui/ assets after the glass redesign."""
import unittest
from pathlib import Path

import honey_replay


class HoneyReplayStaticWhitelistTests(unittest.TestCase):
    def test_every_whitelisted_static_asset_exists(self):
        ui = Path(honey_replay.UI_DIR)
        missing = sorted(name for name in honey_replay.STATIC if not (ui / name).is_file())
        self.assertEqual(missing, [])

    def test_removed_artex_bridge_assets_are_not_whitelisted(self):
        self.assertNotIn("artex.css", honey_replay.STATIC)
        self.assertNotIn("artex-ukiyo.css", honey_replay.STATIC)
        self.assertEqual(set(honey_replay.STATIC), {"index.html", "replay.css", "replay.js"})


if __name__ == "__main__":
    unittest.main()