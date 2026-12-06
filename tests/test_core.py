"""Core unit & integration tests for NexShield AI (db, insights, PDF, scanner, ratelimit)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from app_core.db import (
    activity,
    clear_all,
    create_scan,
    delete_scan,
    get_scan,
    init_db,
    list_scans,
    set_status,
    stats,
)
from app_core.demo_samples import DEMO_SAMPLES
from app_core.insights import get_insights
from app_core.ratelimit import RateLimitExceeded, check_and_record_scan
from app_core.report import build_pdf
from app_core.scanner import MAX_TEXT_LENGTH, MAX_URL_LENGTH, health, run_scan


class TestNexShieldCore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.db_path = Path(self.tmp_dir.name) / "test_nexshield.db"
        init_db(self.db_path)
        self.session_a = "session-a"
        self.session_b = "session-b"

    def tearDown(self) -> None:
        self.tmp_dir.cleanup()

    def test_db_crud_and_session_isolation(self) -> None:
        s1 = create_scan(
            session_id=self.session_a,
            scan_type="url",
            input_text="http://phish.invalid/login",
            prediction="Phishing",
            model_score=0.92,
            score_note="note",
            risk_category="Critical",
            explanation="uses a high-risk/low-cost TLD",
            is_demo=True,
            db_path=self.db_path,
        )
        self.assertTrue(s1["short_id"].startswith("NS-"))
        self.assertEqual(s1["status"], "new")

        # Other session cannot see session_a's scan
        self.assertIsNone(get_scan(s1["id"], session_id=self.session_b, db_path=self.db_path))
        self.assertEqual(list_scans(self.session_b, db_path=self.db_path)["total"], 0)

        # Status update
        updated = set_status(s1["id"], "reviewed", session_id=self.session_a, db_path=self.db_path)
        self.assertIsNotNone(updated)
        self.assertEqual(updated["status"], "reviewed")

        # Delete
        self.assertTrue(delete_scan(s1["id"], session_id=self.session_a, db_path=self.db_path))
        self.assertIsNone(get_scan(s1["id"], session_id=self.session_a, db_path=self.db_path))

    def test_stats_activity_and_insights(self) -> None:
        now = datetime.now(timezone.utc)
        # Current period: 2 critical unreviewed scans on same phishing domain
        for i in range(2):
            create_scan(
                session_id=self.session_a,
                scan_type="url",
                input_text=f"http://repeat-lure.invalid/path{i}",
                prediction="Phishing",
                model_score=0.91,
                score_note="note",
                risk_category="Critical",
                explanation="repeated domain",
                timestamp=(now - timedelta(minutes=10 + i)).strftime("%Y-%m-%dT%H:%M:%SZ"),
                db_path=self.db_path,
            )
        # Previous period: 1 legitimate scan (so has_previous_data is True)
        create_scan(
            session_id=self.session_a,
            scan_type="url",
            input_text="https://docs.example/help",
            prediction="Legitimate",
            model_score=0.12,
            score_note="note",
            risk_category="Low",
            explanation="clean",
            timestamp=(now - timedelta(days=10)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            db_path=self.db_path,
        )

        st_data = stats(self.session_a, range="7d", db_path=self.db_path)
        self.assertEqual(st_data["total_scans"], 2)
        self.assertEqual(st_data["phishing_detected"], 2)
        self.assertEqual(st_data["high_critical_count"], 2)
        self.assertTrue(st_data["has_previous_data"])
        self.assertIsNotNone(st_data["change"])

        act = activity(self.session_a, range="24h", db_path=self.db_path)
        self.assertEqual(len(act), 24)
        self.assertEqual(sum(b["total"] for b in act), 2)

        ins = get_insights(self.session_a, time_range="7d", db_path=self.db_path)
        titles = [x["title"] for x in ins]
        self.assertTrue(any("critical-risk" in t for t in titles))
        self.assertTrue(any("Repeated phishing domain" in t for t in titles))
        self.assertTrue(any("Phishing rate rose" in t for t in titles))

        cleared = clear_all(self.session_a, db_path=self.db_path)
        self.assertEqual(cleared, 3)

    def test_pdf_generation(self) -> None:
        rec = create_scan(
            session_id=self.session_a,
            scan_type="message",
            input_text="Test <script>alert(1)</script> urgent message",
            prediction="Phishing",
            model_score=0.88,
            score_note="Uncalibrated score (email model applied to messages)",
            risk_category="Critical",
            explanation="suspicious/urgent phrasing detected (urgent)",
            is_demo=True,
            db_path=self.db_path,
        )
        pdf_bytes = build_pdf(rec["id"], session_id=self.session_a, db_path=self.db_path)
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertGreater(len(pdf_bytes), 500)

    def test_rate_limit_and_input_validation(self) -> None:
        ts: list[float] = []
        for i in range(20):
            check_and_record_scan(ts, max_scans=20, window_seconds=60, now=100.0 + i * 0.1)
        with self.assertRaises(RateLimitExceeded):
            check_and_record_scan(ts, max_scans=20, window_seconds=60, now=105.0)

        with self.assertRaises(ValueError):
            run_scan(self.session_a, "url", "   ", db_path=self.db_path)
        with self.assertRaises(ValueError):
            run_scan(self.session_a, "url", "a" * (MAX_URL_LENGTH + 1), db_path=self.db_path)
        with self.assertRaises(ValueError):
            run_scan(self.session_a, "email", "b" * (MAX_TEXT_LENGTH + 1), db_path=self.db_path)

    def test_predict_wrappers_with_demo_samples(self) -> None:
        h = health()
        self.assertTrue(h["healthy"], msg=f"Models failed health check: {h}")

        phish_url = DEMO_SAMPLES["url"][0]["value"]
        legit_url = DEMO_SAMPLES["url"][2]["value"]
        r_phish_url = run_scan(self.session_a, "url", phish_url, is_demo=True, db_path=self.db_path)
        r_legit_url = run_scan(self.session_a, "url", legit_url, is_demo=True, db_path=self.db_path)
        self.assertEqual(r_phish_url["prediction"], "Phishing")
        self.assertEqual(r_legit_url["prediction"], "Legitimate")

        phish_email = DEMO_SAMPLES["email"][0]["value"]
        legit_email = DEMO_SAMPLES["email"][2]["value"]
        r_phish_email = run_scan(self.session_a, "email", phish_email, is_demo=True, db_path=self.db_path)
        r_legit_email = run_scan(self.session_a, "email", legit_email, is_demo=True, db_path=self.db_path)
        self.assertEqual(r_phish_email["prediction"], "Phishing")
        self.assertEqual(r_legit_email["prediction"], "Legitimate")

        msg_phish = DEMO_SAMPLES["message"][0]["value"]
        r_msg = run_scan(self.session_a, "message", msg_phish, is_demo=True, db_path=self.db_path)
        self.assertIn("email model applied to messages", r_msg["score_note"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
