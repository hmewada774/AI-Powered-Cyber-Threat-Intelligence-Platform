-- SQLite Database Schema DDL for AI-Powered Threat Intelligence Platform
-- Location: database/schema.sql

-- Enable Foreign Key Support (run as PRAGMA at connection time)
-- PRAGMA foreign_keys = ON;

-- 1. Users Table
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE NOT NULL,
    hashed_password TEXT NOT NULL,
    is_active INTEGER DEFAULT 1, -- 1 for True, 0 for False
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 2. Search History Table (Auditing queries made by users)
CREATE TABLE IF NOT EXISTS search_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    query_target TEXT NOT NULL,          -- IP address (e.g. 1.1.1.1) or Domain (e.g. evil.com)
    query_type TEXT NOT NULL,            -- 'IP' or 'DOMAIN'
    queried_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users (id) ON DELETE CASCADE
);

-- 3. IP Analysis Table (Caches detailed IP intelligence and threat scoring)
CREATE TABLE IF NOT EXISTS ip_analysis (
    ip_address TEXT PRIMARY KEY,
    abuse_score INTEGER NOT NULL,
    country TEXT,
    isp TEXT,
    threat_score REAL NOT NULL,
    severity TEXT NOT NULL,              -- 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    raw_data TEXT NOT NULL,              -- Serialized JSON containing AbuseIPDB, IPinfo, and OTX details
    ai_summary TEXT,                     -- Summary output from Google Gemini API
    analyzed_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 4. Domain Analysis Table (Caches detailed Domain intelligence and threat scoring)
CREATE TABLE IF NOT EXISTS domain_analysis (
    domain_name TEXT PRIMARY KEY,
    registrar TEXT,
    age_days INTEGER,
    threat_score REAL NOT NULL,
    severity TEXT NOT NULL,              -- 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'
    raw_data TEXT NOT NULL,              -- Serialized JSON containing dnspython, whois, and OTX details
    ai_summary TEXT,                     -- Summary output from Google Gemini API
    analyzed_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- 5. Reports Table (Keeps track of generated threat reports)
CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY,                 -- UUID string
    query_target TEXT NOT NULL,          -- IP or Domain associated with the report
    report_type TEXT NOT NULL,           -- 'PDF' or 'EXCEL'
    file_path TEXT NOT NULL,             -- Path to the file stored on disk
    generated_at DATETIME DEFAULT CURRENT_TIMESTAMP
);

-- Indices for performance
CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);
CREATE INDEX IF NOT EXISTS idx_search_history_user_id ON search_history(user_id);
CREATE INDEX IF NOT EXISTS idx_search_history_target ON search_history(query_target);
CREATE INDEX IF NOT EXISTS idx_reports_target ON reports(query_target);
