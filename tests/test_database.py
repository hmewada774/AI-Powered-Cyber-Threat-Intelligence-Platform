import os
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database.connection import DatabaseConnectionManager
from database.repository import ThreatRepository


class TestDatabaseConnection(unittest.TestCase):
    """Test database connection initialization and schema creation."""

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.tmp.name
        self.tmp.close()

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_init_creates_schema(self):
        mgr = DatabaseConnectionManager(self.db_path)
        mgr.initialize_database()
        with mgr.get_connection() as conn:
            tables = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name"
            ).fetchall()
            table_names = [r["name"] for r in tables]
            for tbl in ["users", "search_history", "ip_analysis", "domain_analysis", "reports"]:
                self.assertIn(tbl, table_names, f"Missing table: {tbl}")

    def test_wal_mode_enabled(self):
        mgr = DatabaseConnectionManager(self.db_path)
        mgr.initialize_database()
        with mgr.get_connection() as conn:
            row = conn.execute("PRAGMA journal_mode").fetchone()
            self.assertEqual(row[0].upper(), "WAL")

    def test_foreign_keys_enabled(self):
        mgr = DatabaseConnectionManager(self.db_path)
        mgr.initialize_database()
        with mgr.get_connection() as conn:
            row = conn.execute("PRAGMA foreign_keys").fetchone()
            self.assertEqual(row[0], 1)

    def test_init_raises_on_bad_schema_path(self):
        mgr = DatabaseConnectionManager(self.db_path)
        with self.assertRaises(FileNotFoundError):
            mgr.initialize_database(schema_file_path="/nonexistent/schema.sql")

    def test_env_database_url_parsing(self):
        os.environ["DATABASE_URL"] = "sqlite:///./test_parsed.db"
        mgr = DatabaseConnectionManager()
        self.assertIn("test_parsed.db", mgr.db_path)
        os.environ.pop("DATABASE_URL", None)


class TestRepository(unittest.TestCase):
    """Test CRUD operations."""

    def setUp(self):
        self.tmp = tempfile.NamedTemporaryFile(suffix=".db", delete=False)
        self.db_path = self.tmp.name
        self.tmp.close()
        self.mgr = DatabaseConnectionManager(self.db_path)
        self.mgr.initialize_database()
        self.repo = ThreatRepository(self.mgr)

    def tearDown(self):
        if os.path.exists(self.db_path):
            os.unlink(self.db_path)

    def test_create_and_get_user(self):
        uid = self.repo.create_user("alice", "alice@test.com", "hash123")
        self.assertIsNotNone(uid)
        user = self.repo.get_user_by_id(uid)
        self.assertEqual(user["username"], "alice")
        self.assertEqual(user["email"], "alice@test.com")

    def test_get_user_by_username(self):
        self.repo.create_user("bob", "bob@test.com", "hash456")
        user = self.repo.get_user_by_username("bob")
        self.assertIsNotNone(user)
        self.assertEqual(user["email"], "bob@test.com")

    def test_duplicate_username_returns_none(self):
        self.repo.create_user("alice", "a@test.com", "h1")
        uid2 = self.repo.create_user("alice", "b@test.com", "h2")
        self.assertIsNone(uid2)

    def test_delete_user(self):
        uid = self.repo.create_user("carol", "carol@test.com", "h")
        self.assertTrue(self.repo.delete_user(uid))
        self.assertFalse(self.repo.delete_user(9999))

    def test_add_and_get_history(self):
        uid = self.repo.create_user("dave", "dave@test.com", "h")
        hid = self.repo.add_history_entry(uid, "8.8.8.8", "IP")
        self.assertIsNotNone(hid)
        hist = self.repo.get_user_history(uid)
        self.assertEqual(len(hist), 1)
        self.assertEqual(hist[0]["query_target"], "8.8.8.8")

    def test_get_all_history_with_username(self):
        uid = self.repo.create_user("eve", "eve@test.com", "h")
        self.repo.add_history_entry(uid, "1.1.1.1", "IP")
        all_hist = self.repo.get_all_history()
        self.assertEqual(len(all_hist), 1)
        self.assertEqual(all_hist[0]["username"], "eve")

    def test_history_pagination(self):
        uid = self.repo.create_user("frank", "frank@test.com", "h")
        for i in range(5):
            self.repo.add_history_entry(uid, f"10.0.0.{i}", "IP")
        self.assertEqual(len(self.repo.get_all_history(limit=2)), 2)
        self.assertEqual(len(self.repo.get_all_history(limit=10)), 5)

    def test_ip_analysis_cache(self):
        raw = {"abuseipdb": {"score": 85}}
        self.repo.save_ip_analysis(
            "8.8.8.8", 0, "US", "Google", 0.0, "Safe", raw, "Safe IP"
        )
        cached = self.repo.get_ip_analysis("8.8.8.8")
        self.assertIsNotNone(cached)
        self.assertEqual(cached["country"], "US")
        self.assertEqual(cached["ai_summary"], "Safe IP")
        self.assertIsInstance(cached["raw_data"], dict)

    def test_ip_analysis_upsert(self):
        raw = {"data": "v1"}
        self.repo.save_ip_analysis("1.1.1.1", 50, "US", "ISP", 50.0, "Suspicious", raw)
        self.repo.save_ip_analysis("1.1.1.1", 90, "RU", "ISP2", 90.0, "Malicious", raw)
        cached = self.repo.get_ip_analysis("1.1.1.1")
        self.assertEqual(cached["abuse_score"], 90)
        self.assertEqual(cached["country"], "RU")

    def test_ip_analysis_not_found(self):
        self.assertIsNone(self.repo.get_ip_analysis("99.99.99.99"))

    def test_domain_analysis_cache(self):
        raw = {"whois": {"registrar": "MarkMonitor"}}
        self.repo.save_domain_analysis("google.com", "MarkMonitor", 8000, 0.0, "Safe", raw)
        cached = self.repo.get_domain_analysis("google.com")
        self.assertIsNotNone(cached)
        self.assertEqual(cached["registrar"], "MarkMonitor")

    def test_domain_analysis_upsert(self):
        raw = {}
        self.repo.save_domain_analysis("example.com", "Reg1", 100, 30.0, "Suspicious", raw)
        self.repo.save_domain_analysis("example.com", "Reg2", 200, 60.0, "Malicious", raw)
        cached = self.repo.get_domain_analysis("example.com")
        self.assertEqual(cached["registrar"], "Reg2")
        self.assertEqual(cached["age_days"], 200)

    def test_report_metadata(self):
        self.repo.save_report_metadata("r1", "8.8.8.8", "PDF", "/tmp/report.pdf")
        meta = self.repo.get_report_metadata("r1")
        self.assertIsNotNone(meta)
        self.assertEqual(meta["report_type"], "PDF")
        self.assertIsNone(self.repo.get_report_metadata("nonexistent"))

    def test_get_reports_by_target(self):
        self.repo.save_report_metadata("r1", "8.8.8.8", "PDF", "/tmp/a.pdf")
        self.repo.save_report_metadata("r2", "8.8.8.8", "EXCEL", "/tmp/b.xlsx")
        reports = self.repo.get_reports_by_target("8.8.8.8")
        self.assertEqual(len(reports), 2)

    def test_empty_database_behaviors(self):
        uid = self.repo.create_user("newuser", "new@test.com", "h")
        hist = self.repo.get_user_history(uid)
        self.assertEqual(len(hist), 0)
        all_hist = self.repo.get_all_history()
        self.assertEqual(len(all_hist), 0)


if __name__ == "__main__":
    unittest.main()
