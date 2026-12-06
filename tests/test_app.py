"""Streamlit AppTest smoke tests for app.py and every page in app_pages/."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))


class TestStreamlitPages(unittest.TestCase):
    def _assert_no_exceptions(self, at: AppTest, label: str) -> None:
        self.assertEqual(
            len(at.exception),
            0,
            msg=f"{label} raised exceptions: {[e.value for e in at.exception]}",
        )

    def test_entrypoint_app(self) -> None:
        at = AppTest.from_file(str(ROOT_DIR / "app.py"), default_timeout=20)
        at.run()
        self._assert_no_exceptions(at, "app.py")

    def test_all_pages_individually(self) -> None:
        pages = [
            "app_pages/dashboard.py",
            "app_pages/url_scanner.py",
            "app_pages/email_scanner.py",
            "app_pages/message_scanner.py",
            "app_pages/scan_results.py",
            "app_pages/about.py",
        ]
        for rel_path in pages:
            at = AppTest.from_file(str(ROOT_DIR / rel_path), default_timeout=20)
            at.session_state["session_id"] = "apptest-session"
            at.session_state["scan_timestamps"] = []
            at.session_state["demo_mode"] = False
            at.session_state["global_timeframe"] = "7D"
            at.run()
            self._assert_no_exceptions(at, rel_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
