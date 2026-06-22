# CRUD Operations Repository for Threat Intelligence Platform
# Location: database/repository.py

import json
import logging
import sqlite3
from typing import List, Optional, Dict, Any
from database.connection import DatabaseConnectionManager

logger = logging.getLogger("platform.database.repository")


class ThreatRepository:
    """Encapsulates CRUD operations for users, search history, IP/Domain analyses, and reports."""

    def __init__(self, db_manager: DatabaseConnectionManager):
        self.db_manager = db_manager

    # ==========================================
    # USER OPERATIONS
    # ==========================================

    def create_user(self, username: str, email: str, hashed_password: str) -> Optional[int]:
        """Creates a new user record. Returns the new user's ID, or None if insertion failed."""
        query = """
            INSERT INTO users (username, email, hashed_password)
            VALUES (?, ?, ?);
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (username, email, hashed_password))
                user_id = cursor.lastrowid
                logger.info(f"User '{username}' created successfully with ID: {user_id}")
                return user_id
        except sqlite3.IntegrityError as e:
            logger.warning(f"Integrity violation during user creation (duplicate username/email): {e}")
            return None
        except sqlite3.Error as e:
            logger.error(f"Error creating user '{username}': {e}", exc_info=True)
            raise

    def get_user_by_id(self, user_id: int) -> Optional[Dict[str, Any]]:
        """Retrieves a user by their ID."""
        query = "SELECT id, username, email, is_active, created_at FROM users WHERE id = ?;"
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (user_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except sqlite3.Error as e:
            logger.error(f"Error fetching user by ID {user_id}: {e}", exc_info=True)
            raise

    def get_user_by_username(self, username: str) -> Optional[Dict[str, Any]]:
        """Retrieves a user by their username, including password hash (for authentication)."""
        query = "SELECT id, username, email, hashed_password, is_active, created_at FROM users WHERE username = ?;"
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (username,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except sqlite3.Error as e:
            logger.error(f"Error fetching user by username '{username}': {e}", exc_info=True)
            raise

    def delete_user(self, user_id: int) -> bool:
        """Deletes a user by their ID. Returns True if a record was deleted, False otherwise."""
        query = "DELETE FROM users WHERE id = ?;"
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (user_id,))
                rows_affected = cursor.rowcount
                if rows_affected > 0:
                    logger.info(f"User ID {user_id} deleted successfully.")
                    return True
                else:
                    logger.warning(f"No user found to delete with ID {user_id}.")
                    return False
        except sqlite3.Error as e:
            logger.error(f"Error deleting user ID {user_id}: {e}", exc_info=True)
            raise

    # ==========================================
    # SEARCH HISTORY OPERATIONS
    # ==========================================

    def add_history_entry(self, user_id: int, query_target: str, query_type: str) -> Optional[int]:
        """Logs a threat query search event in the search history."""
        query = """
            INSERT INTO search_history (user_id, query_target, query_type)
            VALUES (?, ?, ?);
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (user_id, query_target, query_type.upper()))
                history_id = cursor.lastrowid
                logger.info(f"Logged search query for '{query_target}' ({query_type}) by User ID {user_id}")
                return history_id
        except sqlite3.Error as e:
            logger.error(f"Error logging search history for target '{query_target}': {e}", exc_info=True)
            raise

    def get_user_history(self, user_id: int, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """Retrieves history records for a specific user with pagination."""
        query = """
            SELECT id, query_target, query_type, queried_at
            FROM search_history
            WHERE user_id = ?
            ORDER BY queried_at DESC, id DESC
            LIMIT ? OFFSET ?;
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (user_id, limit, offset))
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
        except sqlite3.Error as e:
            logger.error(f"Error fetching history for User ID {user_id}: {e}", exc_info=True)
            raise

    def get_all_history(self, limit: int = 50, offset: int = 0) -> List[Dict[str, Any]]:
        """Retrieves global history records (with usernames) with pagination."""
        query = """
            SELECT sh.id, sh.user_id, u.username, sh.query_target, sh.query_type, sh.queried_at
            FROM search_history sh
            JOIN users u ON sh.user_id = u.id
            ORDER BY sh.queried_at DESC, sh.id DESC
            LIMIT ? OFFSET ?;
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (limit, offset))
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
        except sqlite3.Error as e:
            logger.error(f"Error fetching global search history: {e}", exc_info=True)
            raise

    def count_all_history(self) -> int:
        """Returns the total number of history records."""
        query = "SELECT COUNT(*) as cnt FROM search_history;"
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query)
                row = cursor.fetchone()
                return row["cnt"] if row else 0
        except sqlite3.Error as e:
            logger.error(f"Error counting search history: {e}", exc_info=True)
            return 0

    # ==========================================
    # IP ANALYSIS CACHE OPERATIONS
    # ==========================================

    def save_ip_analysis(
        self,
        ip_address: str,
        abuse_score: int,
        country: Optional[str],
        isp: Optional[str],
        threat_score: float,
        severity: str,
        raw_data: Dict[str, Any],
        ai_summary: Optional[str] = None
    ) -> bool:
        """Saves or updates (UPSERT) IP analysis data in the cache database."""
        query = """
            INSERT INTO ip_analysis (
                ip_address, abuse_score, country, isp, threat_score, severity, raw_data, ai_summary, analyzed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(ip_address) DO UPDATE SET
                abuse_score = excluded.abuse_score,
                country = excluded.country,
                isp = excluded.isp,
                threat_score = excluded.threat_score,
                severity = excluded.severity,
                raw_data = excluded.raw_data,
                ai_summary = excluded.ai_summary,
                analyzed_at = CURRENT_TIMESTAMP;
        """
        try:
            serialized_raw = json.dumps(raw_data)
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (
                    ip_address, abuse_score, country, isp, threat_score, severity, serialized_raw, ai_summary
                ))
                logger.info(f"Saved/Updated IP Analysis Cache for IP: {ip_address} (Score: {threat_score})")
                return True
        except sqlite3.Error as e:
            logger.error(f"Error caching IP analysis for IP '{ip_address}': {e}", exc_info=True)
            raise

    def get_ip_analysis(self, ip_address: str) -> Optional[Dict[str, Any]]:
        """Retrieves cached IP analysis, deserializing raw JSON fields."""
        query = """
            SELECT ip_address, abuse_score, country, isp, threat_score, severity, raw_data, ai_summary, analyzed_at
            FROM ip_analysis
            WHERE ip_address = ?;
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (ip_address,))
                row = cursor.fetchone()
                if not row:
                    return None
                
                res = dict(row)
                # Deserialize raw JSON data
                try:
                    res["raw_data"] = json.loads(res["raw_data"])
                except (json.JSONDecodeError, TypeError) as parse_err:
                    logger.error(f"Error deserializing cached JSON for IP {ip_address}: {parse_err}")
                    res["raw_data"] = {}
                return res
        except sqlite3.Error as e:
            logger.error(f"Error retrieving cached IP analysis for IP '{ip_address}': {e}", exc_info=True)
            raise

    # ==========================================
    # DOMAIN ANALYSIS CACHE OPERATIONS
    # ==========================================

    def save_domain_analysis(
        self,
        domain_name: str,
        registrar: Optional[str],
        age_days: Optional[int],
        threat_score: float,
        severity: str,
        raw_data: Dict[str, Any],
        ai_summary: Optional[str] = None
    ) -> bool:
        """Saves or updates (UPSERT) domain analysis data in the cache database."""
        query = """
            INSERT INTO domain_analysis (
                domain_name, registrar, age_days, threat_score, severity, raw_data, ai_summary, analyzed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(domain_name) DO UPDATE SET
                registrar = excluded.registrar,
                age_days = excluded.age_days,
                threat_score = excluded.threat_score,
                severity = excluded.severity,
                raw_data = excluded.raw_data,
                ai_summary = excluded.ai_summary,
                analyzed_at = CURRENT_TIMESTAMP;
        """
        try:
            serialized_raw = json.dumps(raw_data)
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (
                    domain_name.lower(), registrar, age_days, threat_score, severity, serialized_raw, ai_summary
                ))
                logger.info(f"Saved/Updated Domain Analysis Cache for Domain: {domain_name} (Score: {threat_score})")
                return True
        except sqlite3.Error as e:
            logger.error(f"Error caching Domain analysis for Domain '{domain_name}': {e}", exc_info=True)
            raise

    def get_domain_analysis(self, domain_name: str) -> Optional[Dict[str, Any]]:
        """Retrieves cached domain analysis, deserializing raw JSON fields."""
        query = """
            SELECT domain_name, registrar, age_days, threat_score, severity, raw_data, ai_summary, analyzed_at
            FROM domain_analysis
            WHERE domain_name = ?;
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (domain_name.lower(),))
                row = cursor.fetchone()
                if not row:
                    return None
                
                res = dict(row)
                # Deserialize raw JSON data
                try:
                    res["raw_data"] = json.loads(res["raw_data"])
                except (json.JSONDecodeError, TypeError) as parse_err:
                    logger.error(f"Error deserializing cached JSON for Domain {domain_name}: {parse_err}")
                    res["raw_data"] = {}
                return res
        except sqlite3.Error as e:
            logger.error(f"Error retrieving cached Domain analysis for Domain '{domain_name}': {e}", exc_info=True)
            raise

    # ==========================================
    # REPORTS CACHE OPERATIONS
    # ==========================================

    def save_report_metadata(
        self,
        report_id: str,
        query_target: str,
        report_type: str,
        file_path: str
    ) -> bool:
        """Saves generated report metadata record."""
        query = """
            INSERT INTO reports (id, query_target, report_type, file_path, generated_at)
            VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(id) DO UPDATE SET
                query_target = excluded.query_target,
                report_type = excluded.report_type,
                file_path = excluded.file_path,
                generated_at = CURRENT_TIMESTAMP;
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (
                    report_id, query_target, report_type.upper(), file_path
                ))
                logger.info(f"Saved Report ID {report_id} ({report_type}) metadata for: {query_target}")
                return True
        except sqlite3.Error as e:
            logger.error(f"Error saving report metadata for ID '{report_id}': {e}", exc_info=True)
            raise

    def get_report_metadata(self, report_id: str) -> Optional[Dict[str, Any]]:
        """Retrieves metadata of a generated report by report UUID."""
        query = "SELECT id, query_target, report_type, file_path, generated_at FROM reports WHERE id = ?;"
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (report_id,))
                row = cursor.fetchone()
                return dict(row) if row else None
        except sqlite3.Error as e:
            logger.error(f"Error retrieving report metadata for ID '{report_id}': {e}", exc_info=True)
            raise

    def get_reports_by_target(self, query_target: str) -> List[Dict[str, Any]]:
        """Retrieves all generated reports metadata associated with an IP or Domain target."""
        query = """
            SELECT id, query_target, report_type, file_path, generated_at
            FROM reports
            WHERE query_target = ?
            ORDER BY generated_at DESC;
        """
        try:
            with self.db_manager.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute(query, (query_target,))
                rows = cursor.fetchall()
                return [dict(row) for row in rows]
        except sqlite3.Error as e:
            logger.error(f"Error retrieving reports for target '{query_target}': {e}", exc_info=True)
            raise
