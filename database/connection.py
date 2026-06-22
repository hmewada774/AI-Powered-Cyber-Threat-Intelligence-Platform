# Database Connection Manager
# Location: database/connection.py

import os
import sqlite3
import logging
from contextlib import contextmanager
from typing import Generator

# Setup logger for database operations
logger = logging.getLogger("platform.database.connection")
if not logger.hasHandlers():
    handler = logging.StreamHandler()
    formatter = logging.Formatter('[%(asctime)s] %(levelname)s [%(name)s]: %(message)s')
    handler.setFormatter(formatter)
    logger.addHandler(handler)
    logger.setLevel(logging.INFO)


class DatabaseConnectionManager:
    """Manages SQLite database connections, initialization, and configuration."""

    def __init__(self, db_path: str = None):
        if db_path is None:
            # Check environment variable first, defaulting to 'threat_intel.db'
            env_path = os.getenv("DATABASE_URL", "threat_intel.db")
            # Strip standard SQLAlchemy/Pydantic connection prefix if present
            if env_path.startswith("sqlite:///"):
                env_path = env_path.replace("sqlite:///", "", 1)
            db_path = env_path

        self.db_path = os.path.abspath(db_path)
        logger.debug(f"Database connection manager initialized with path: {self.db_path}")

    def initialize_database(self, schema_file_path: str = None) -> None:
        """Initializes database tables by executing DDL from the schema SQL file."""
        if schema_file_path is None:
            # Default to adjacent schema.sql location
            base_dir = os.path.dirname(os.path.abspath(__file__))
            schema_file_path = os.path.join(base_dir, "schema.sql")

        if not os.path.exists(schema_file_path):
            error_msg = f"Schema file not found at path: {schema_file_path}"
            logger.error(error_msg)
            raise FileNotFoundError(error_msg)

        logger.info(f"Initializing database at {self.db_path} using schema {schema_file_path}")
        
        # Ensure parent directories exist
        db_dir = os.path.dirname(self.db_path)
        if db_dir and not os.path.exists(db_dir):
            os.makedirs(db_dir, exist_ok=True)
            logger.info(f"Created directory structure for database: {db_dir}")

        try:
            with open(schema_file_path, "r", encoding="utf-8") as f:
                schema_sql = f.read()

            with self.get_connection() as conn:
                conn.executescript(schema_sql)
            
            logger.info("Database schema successfully initialized.")
        except (sqlite3.Error, OSError) as e:
            logger.critical(f"Failed to initialize database: {e}", exc_info=True)
            raise

    @contextmanager
    def get_connection(self) -> Generator[sqlite3.Connection, None, None]:
        """
        Thread-safe SQLite connection context manager.
        Enables WAL mode, foreign keys, and dictionary-like row factory.
        Rolls back transactions on exceptions and automatically closes connections.
        """
        conn = None
        try:
            # Set check_same_thread=False to support multi-threaded applications (like FastAPI/Streamlit)
            # SQLite handles concurrency internally via serialization and locking
            conn = sqlite3.connect(
                self.db_path, 
                timeout=30.0,  # Wait up to 30s if DB is locked before raising OperationalError
                check_same_thread=False
            )
            
            # Configure connection settings
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")  # Write-Ahead Logging for high concurrent read/write
            conn.execute("PRAGMA synchronous = NORMAL;") # Fast write synchronization, safe enough in WAL
            
            yield conn
            
            # Commit connection changes if no exception was raised
            conn.commit()
        except sqlite3.Error as e:
            logger.error(f"SQLite transaction database error: {e}", exc_info=True)
            if conn:
                try:
                    conn.rollback()
                    logger.info("Database transaction successfully rolled back.")
                except sqlite3.Error as rb_err:
                    logger.critical(f"Failed to rollback database transaction: {rb_err}", exc_info=True)
            raise
        except Exception as e:
            logger.error(f"Non-SQL exception during database operation: {e}", exc_info=True)
            if conn:
                try:
                    conn.rollback()
                    logger.info("Database transaction successfully rolled back.")
                except sqlite3.Error as rb_err:
                    logger.critical(f"Failed to rollback database transaction: {rb_err}", exc_info=True)
            raise
        finally:
            if conn:
                conn.close()
