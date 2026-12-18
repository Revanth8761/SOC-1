import React, { useState } from 'react';
import {
  X,
  FileCode,
  Copy,
  Check,
  Download,
  Terminal,
  Database,
  Layers,
  Code2,
  Play
} from 'lucide-react';

interface PythonCodeModalProps {
  isOpen: boolean;
  onClose: () => void;
}

const PYTHON_FILES: { [filename: string]: { description: string; code: string } } = {
  'run_desktop_app.py': {
    description: 'ALL-IN-ONE STANDALONE SCRIPT: Zero dependencies besides PyQt6. Auto-creates SQLite database and launches the complete SOC GUI!',
    code: `"""
DEFENDER-SOC // Threat Intelligence & IOC Correlation Desktop Platform
ALL-IN-ONE STANDALONE EXECUTABLE
Requirements: pip install PyQt6
Usage: python run_desktop_app.py
"""

import sys
import os
import re
import sqlite3
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QHBoxLayout, QVBoxLayout,
    QStackedWidget, QPushButton, QLabel, QStatusBar, QTableWidget,
    QTableWidgetItem, QHeaderView, QLineEdit, QTextEdit, QComboBox,
    QSpinBox, QGroupBox, QGridLayout, QMessageBox, QFrame
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor, QFont

# ==========================================
# 1. EMBEDDED DATABASE MANAGER (SQLite Zero-Config)
# ==========================================
class DatabaseManager:
    def __init__(self):
        self.db_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "defender_soc.db")
        self.init_database()

    def get_conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def fetch_all(self, sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
        with self.get_conn() as conn:
            cur = conn.cursor()
            cur.execute(sql.replace("%s", "?"), params)
            return [dict(r) for r in cur.fetchall()]

    def fetch_one(self, sql: str, params: tuple = ()) -> Optional[Dict[str, Any]]:
        with self.get_conn() as conn:
            cur = conn.cursor()
            cur.execute(sql.replace("%s", "?"), params)
            row = cur.fetchone()
            return dict(row) if row else None

    def execute(self, sql: str, params: tuple = ()) -> int:
        with self.get_conn() as conn:
            cur = conn.cursor()
            cur.execute(sql.replace("%s", "?"), params)
            conn.commit()
            return cur.lastrowid or 0

    def init_database(self):
        with self.get_conn() as conn:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT NOT NULL,
                    role TEXT DEFAULT 'SOC_ANALYST'
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS iocs (
                    ioc_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL UNIQUE,
                    threat_type TEXT NOT NULL,
                    confidence INTEGER DEFAULT 85,
                    severity TEXT DEFAULT 'High',
                    risk_score INTEGER DEFAULT 75,
                    status TEXT DEFAULT 'Active',
                    source TEXT DEFAULT 'Internal Feed',
                    description TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    status TEXT DEFAULT 'New',
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    raw_log TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_number TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT DEFAULT 'High',
                    status TEXT DEFAULT 'New',
                    assigned_to TEXT DEFAULT 'analyst.chen'
                )
            """)
            conn.commit()

            # Seed initial telemetry data if empty
            cur.execute("SELECT COUNT(*) FROM iocs")
            if cur.fetchone()[0] == 0:
                cur.executemany("""
                    INSERT INTO iocs (ioc_type, ioc_value, threat_type, confidence, severity, risk_score, source, description)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, [
                    ('IPv4', '185.220.101.5', 'Command and Control', 95, 'Critical', 94, 'Zeek Network Tap', 'Cobalt Strike C2 server'),
                    ('Domain', 'secure-banking-verify-login.cc', 'Phishing', 88, 'High', 82, 'AlienVault OTX', 'Credential harvesting landing page'),
                    ('SHA256', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'Ransomware', 99, 'Critical', 98, 'VirusTotal', 'BlackCat / ALPHV payload hash'),
                    ('IPv4', '45.154.255.89', 'Scanner', 75, 'Medium', 60, 'AbuseIPDB', 'Aggressive SSH/RDP brute force scanner'),
                    ('URL', 'http://update-system-kernel.org/drop.sh', 'Malware Drop', 92, 'High', 88, 'Suricata IDS', 'Stage 2 bash reverse shell delivery')
                ])

                cur.executemany("""
                    INSERT INTO alerts (source, alert_type, severity, description, source_ip, destination_ip, status)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, [
                    ('Zeek', 'Correlated C2 Beacon', 'Critical', 'Host 10.0.4.12 beacons to 185.220.101.5', '10.0.4.12', '185.220.101.5', 'Correlated'),
                    ('Wazuh', 'Phishing URL Visited', 'High', 'User visited secure-banking-verify-login.cc', '192.168.1.45', 'secure-banking-verify-login.cc', 'Correlated'),
                    ('Syslog', 'SSH Brute Force Detected', 'Medium', 'Failed root logins from 45.154.255.89', '45.154.255.89', '10.0.1.5', 'New')
                ])

                cur.execute("""
                    INSERT INTO incidents (incident_number, title, severity, status, assigned_to)
                    VALUES ('INC-2026-0001', 'Critical C2 Beaconing to Cobalt Strike Infrastructure', 'Critical', 'Investigating', 'analyst.chen')
                """)
                conn.commit()

# ==========================================
# 2. LOG CORRELATION ENGINE
# ==========================================
class CorrelationEngine:
    def __init__(self, db: DatabaseManager):
        self.db = db
        self.ip_regex = re.compile(r'\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b')
        self.hash_sha256 = re.compile(r'\\b[a-fA-F0-9]{64}\\b')

    def analyze_log(self, raw_log: str, source: str = "Zeek") -> Dict[str, Any]:
        ips = self.ip_regex.findall(raw_log)
        hashes = self.hash_sha256.findall(raw_log)
        candidates = ips + hashes

        if not candidates:
            return {"matched": False, "reason": "No IP or SHA256 indicators discovered in log line."}

        for cand in candidates:
            ioc = self.db.fetch_one("SELECT * FROM iocs WHERE ioc_value = ?", (cand,))
            if ioc:
                # Synthesize correlated alert
                self.db.execute("""
                    INSERT INTO alerts (source, alert_type, severity, description, source_ip, destination_ip, status, raw_log)
                    VALUES (?, ?, ?, ?, ?, ?, 'Correlated', ?)
                """, (
                    source,
                    f"Correlated {ioc['threat_type']}",
                    ioc['severity'],
                    f"Hit on indicator {cand} (Threat: {ioc['threat_type']})",
                    ips[0] if len(ips) > 0 else "127.0.0.1",
                    cand if ioc['ioc_type'] == 'IPv4' else (ips[1] if len(ips) > 1 else cand),
                    raw_log
                ))
                return {
                    "matched": True,
                    "indicator": cand,
                    "type": ioc['ioc_type'],
                    "threat": ioc['threat_type'],
                    "severity": ioc['severity'],
                    "risk_score": ioc['risk_score']
                }

        return {"matched": False, "reason": f"Extracted candidate(s) {candidates} did not match active IOC repository."}

# ==========================================
# 3. PYQT6 DESKTOP GRAPHICAL USER INTERFACE
# ==========================================
class SOCDesktopApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.db = DatabaseManager()
        self.correlation_engine = CorrelationEngine(self.db)

        self.setWindowTitle("DEFENDER-SOC // Threat Intelligence & Correlation Platform")
        self.resize(1300, 800)
        self.init_ui()

    def init_ui(self):
        main_widget = QWidget()
        layout = QHBoxLayout(main_widget)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)

        # Left Navigation Sidebar
        sidebar = QWidget()
        sidebar.setFixedWidth(230)
        sidebar.setStyleSheet("background-color: #020617; border-right: 1px solid #1e293b;")
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(12, 16, 12, 16)
        sb_layout.setSpacing(8)

        brand = QLabel("DEFENDER-SOC")
        brand.setStyleSheet("color: #06b6d4; font-size: 16px; font-weight: bold; margin-bottom: 12px;")
        sb_layout.addWidget(brand)

        self.stack = QStackedWidget()

        nav_tabs = [
            ("Dashboard Overview", 0),
            ("IOC Repository", 1),
            ("Correlation Engine", 2),
            ("Alert Management", 3),
            ("Incident Response", 4),
            ("Explainable Risk Engine", 5)
        ]

        for label, idx in nav_tabs:
            btn = QPushButton(f"  {label}")
            btn.setStyleSheet("""
                QPushButton {
                    text-align: left;
                    padding: 10px 12px;
                    border-radius: 6px;
                    background-color: #0b1329;
                    color: #94a3b8;
                    font-weight: bold;
                    border: 1px solid #1e293b;
                }
                QPushButton:hover {
                    background-color: #0891b2;
                    color: #ffffff;
                }
            """)
            btn.clicked.connect(lambda checked, i=idx: self.stack.setCurrentIndex(i))
            sb_layout.addWidget(btn)

        sb_layout.addStretch()

        db_label = QLabel("DB: SQLite (Zero-Config)\\nStatus: ONLINE\\nEngine: Active")
        db_label.setStyleSheet("color: #10b981; font-size: 11px; padding: 8px; border: 1px solid #065f46; border-radius: 4px;")
        sb_layout.addWidget(db_label)

        layout.addWidget(sidebar)

        # Build Central Subviews
        self.init_dashboard_tab()
        self.init_ioc_tab()
        self.init_correlation_tab()
        self.init_alerts_tab()
        self.init_incidents_tab()
        self.init_risk_tab()

        layout.addWidget(self.stack, 1)
        self.setCentralWidget(main_widget)

        self.statusBar().setStyleSheet("background-color: #020617; color: #94a3b8; padding: 4px;")
        self.statusBar().showMessage("DEFENDER-SOC System Initialized | Ready for Telemetry & Correlation")

    # --- TAB 0: DASHBOARD ---
    def init_dashboard_tab(self):
        page = QWidget()
        page.setStyleSheet("background-color: #0b0f19; color: #f8fafc; padding: 20px;")
        layout = QVBoxLayout(page)

        header = QLabel("SOC Executive Overview & Active Threat Posture")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #06b6d4;")
        layout.addWidget(header)

        # Metrics Row
        grid = QGridLayout()
        iocs_cnt = len(self.db.fetch_all("SELECT * FROM iocs"))
        alerts_cnt = len(self.db.fetch_all("SELECT * FROM alerts"))
        corr_cnt = len(self.db.fetch_all("SELECT * FROM alerts WHERE status='Correlated'"))
        inc_cnt = len(self.db.fetch_all("SELECT * FROM incidents WHERE status != 'Closed'"))

        metrics = [
            ("TOTAL INDICATORS (IOCs)", str(iocs_cnt), "#06b6d4"),
            ("TOTAL ALERTS INGESTED", str(alerts_cnt), "#f59e0b"),
            ("CORRELATED THREAT HITS", str(corr_cnt), "#ef4444"),
            ("ACTIVE INCIDENTS", str(inc_cnt), "#a855f7")
        ]

        for col, (title, val, colr) in enumerate(metrics):
            box = QFrame()
            box.setStyleSheet(f"background-color: #0f172a; border: 1px solid #1e293b; border-radius: 8px; padding: 12px;")
            b_layout = QVBoxLayout(box)
            l_title = QLabel(title)
            l_title.setStyleSheet("color: #94a3b8; font-size: 11px; font-weight: bold;")
            l_val = QLabel(val)
            l_val.setStyleSheet(f"color: {colr}; font-size: 26px; font-weight: bold; margin-top: 4px;")
            b_layout.addWidget(l_title)
            b_layout.addWidget(l_val)
            grid.addWidget(box, 0, col)

        layout.addLayout(grid)

        # Recent Alerts Preview
        layout.addWidget(QLabel("Recent High-Severity Telemetry Alerts:"))
        tbl = QTableWidget()
        tbl.setColumnCount(5)
        tbl.setHorizontalHeaderLabels(["ID", "Source", "Alert Type", "Severity", "Status"])
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tbl.setStyleSheet("background-color: #0f172a; gridline-color: #1e293b; color: #e2e8f0;")

        alerts = self.db.fetch_all("SELECT * FROM alerts ORDER BY alert_id DESC LIMIT 6")
        tbl.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            tbl.setItem(row, 0, QTableWidgetItem(str(a['alert_id'])))
            tbl.setItem(row, 1, QTableWidgetItem(a['source']))
            tbl.setItem(row, 2, QTableWidgetItem(a['alert_type']))
            tbl.setItem(row, 3, QTableWidgetItem(a['severity']))
            tbl.setItem(row, 4, QTableWidgetItem(a['status']))

        layout.addWidget(tbl)
        self.stack.addWidget(page)

    # --- TAB 1: IOC REPOSITORY ---
    def init_ioc_tab(self):
        page = QWidget()
        page.setStyleSheet("background-color: #0b0f19; color: #f8fafc; padding: 20px;")
        layout = QVBoxLayout(page)

        header = QLabel("Threat Intelligence // IOC Repository")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #06b6d4;")
        layout.addWidget(header)

        # Add IOC Bar
        form_layout = QHBoxLayout()
        self.ioc_type_cb = QComboBox()
        self.ioc_type_cb.addItems(["IPv4", "Domain", "SHA256", "URL"])
        self.ioc_val_in = QLineEdit()
        self.ioc_val_in.setPlaceholderText("Enter indicator (e.g. 198.51.100.24)")
        self.ioc_threat_cb = QComboBox()
        self.ioc_threat_cb.addItems(["Command and Control", "Ransomware", "Phishing", "Malware Drop", "Scanner"])
        self.ioc_sev_cb = QComboBox()
        self.ioc_sev_cb.addItems(["Critical", "High", "Medium", "Low"])

        add_btn = QPushButton("Save New IOC")
        add_btn.setStyleSheet("background-color: #0891b2; color: #ffffff; padding: 6px 14px; font-weight: bold; border-radius: 4px;")
        add_btn.clicked.connect(self.save_new_ioc)

        form_layout.addWidget(self.ioc_type_cb)
        form_layout.addWidget(self.ioc_val_in, 2)
        form_layout.addWidget(self.ioc_threat_cb)
        form_layout.addWidget(self.ioc_sev_cb)
        form_layout.addWidget(add_btn)
        layout.addLayout(form_layout)

        # Table
        self.ioc_table = QTableWidget()
        self.ioc_table.setColumnCount(6)
        self.ioc_table.setHorizontalHeaderLabels(["ID", "Type", "Indicator Value", "Threat Category", "Severity", "Risk Score"])
        self.ioc_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.ioc_table.setStyleSheet("background-color: #0f172a; gridline-color: #1e293b; color: #e2e8f0;")
        layout.addWidget(self.ioc_table)

        self.refresh_iocs_table()
        self.stack.addWidget(page)

    def refresh_iocs_table(self):
        iocs = self.db.fetch_all("SELECT * FROM iocs ORDER BY risk_score DESC")
        self.ioc_table.setRowCount(len(iocs))
        for row, item in enumerate(iocs):
            self.ioc_table.setItem(row, 0, QTableWidgetItem(str(item['ioc_id'])))
            self.ioc_table.setItem(row, 1, QTableWidgetItem(item['ioc_type']))
            self.ioc_table.setItem(row, 2, QTableWidgetItem(item['ioc_value']))
            self.ioc_table.setItem(row, 3, QTableWidgetItem(item['threat_type']))
            self.ioc_table.setItem(row, 4, QTableWidgetItem(item['severity']))
            self.ioc_table.setItem(row, 5, QTableWidgetItem(f"{item['risk_score']}/100"))

    def save_new_ioc(self):
        val = self.ioc_val_in.text().strip()
        if not val:
            QMessageBox.warning(self, "Validation Error", "Please enter an indicator value.")
            return

        sev = self.ioc_sev_cb.currentText()
        risk = 95 if sev == 'Critical' else (80 if sev == 'High' else 50)
        try:
            self.db.execute("""
                INSERT INTO iocs (ioc_type, ioc_value, threat_type, severity, risk_score)
                VALUES (?, ?, ?, ?, ?)
            """, (self.ioc_type_cb.currentText(), val, self.ioc_threat_cb.currentText(), sev, risk))
            self.ioc_val_in.clear()
            self.refresh_iocs_table()
            QMessageBox.information(self, "Success", f"IOC '{val}' successfully added to database!")
        except Exception as e:
            QMessageBox.critical(self, "Database Error", str(e))

    # --- TAB 2: CORRELATION ENGINE ---
    def init_correlation_tab(self):
        page = QWidget()
        page.setStyleSheet("background-color: #0b0f19; color: #f8fafc; padding: 20px;")
        layout = QVBoxLayout(page)

        header = QLabel("Automated Log Correlation & Ingestion Engine")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #06b6d4;")
        layout.addWidget(header)

        layout.addWidget(QLabel("Paste Raw Network/Host Log (Zeek, Wazuh, Syslog, Firewall):"))
        self.log_input = QTextEdit()
        self.log_input.setPlaceholderText("e.g.: {\"timestamp\": \"2026-09-20T20:45:00Z\", \"src_ip\": \"10.0.4.12\", \"id.resp_h\": \"185.220.101.5\", \"proto\": \"tcp\"}")
        self.log_input.setText('{"timestamp": "2026-09-20T20:55:12Z", "src_ip": "10.0.4.88", "dst_ip": "185.220.101.5", "note": "Outbound Beaconing"}')
        self.log_input.setFixedHeight(90)
        self.log_input.setStyleSheet("background-color: #020617; border: 1px solid #334155; color: #06b6d4; font-family: monospace;")
        layout.addWidget(self.log_input)

        run_btn = QPushButton("Execute Threat Correlation Pipeline")
        run_btn.setStyleSheet("background-color: #0e7490; color: #ffffff; padding: 10px; font-weight: bold; border-radius: 6px;")
        run_btn.clicked.connect(self.run_correlation)
        layout.addWidget(run_btn)

        self.corr_result_label = QLabel("Awaiting log analysis...")
        self.corr_result_label.setStyleSheet("padding: 14px; background-color: #0f172a; border: 1px solid #1e293b; border-radius: 6px; font-family: monospace;")
        layout.addWidget(self.corr_result_label)

        self.stack.addWidget(page)

    def run_correlation(self):
        raw = self.log_input.toPlainText().strip()
        if not raw:
            return

        result = self.correlation_engine.analyze_log(raw)
        if result['matched']:
            msg = (
                f"🚨 [CORRELATION HIT - THREAT DETECTED]\n"
                f"• Indicator Matched : {result['indicator']} ({result['type']})\n"
                f"• Threat Category   : {result['threat']}\n"
                f"• Severity Tier     : {result['severity']}\n"
                f"• Calculated Risk   : {result['risk_score']}/100\n"
                f"• Action Taken      : Correlated alert generated & logged to database alerts table!"
            )
            self.corr_result_label.setStyleSheet("padding: 14px; background-color: #450a0a; border: 1px solid #dc2626; color: #fecaca; font-family: monospace;")
        else:
            msg = f"ℹ️ [NO HIT]: {result['reason']}"
            self.corr_result_label.setStyleSheet("padding: 14px; background-color: #0f172a; border: 1px solid #1e293b; color: #94a3b8; font-family: monospace;")

        self.corr_result_label.setText(msg)

    # --- TAB 3: ALERTS MANAGEMENT ---
    def init_alerts_tab(self):
        page = QWidget()
        page.setStyleSheet("background-color: #0b0f19; color: #f8fafc; padding: 20px;")
        layout = QVBoxLayout(page)

        header = QLabel("Security Alerts & Triage Queue")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #06b6d4;")
        layout.addWidget(header)

        tbl = QTableWidget()
        tbl.setColumnCount(6)
        tbl.setHorizontalHeaderLabels(["ID", "Source", "Alert Type", "Severity", "Destination", "Status"])
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tbl.setStyleSheet("background-color: #0f172a; gridline-color: #1e293b; color: #e2e8f0;")

        alerts = self.db.fetch_all("SELECT * FROM alerts ORDER BY alert_id DESC")
        tbl.setRowCount(len(alerts))
        for row, a in enumerate(alerts):
            tbl.setItem(row, 0, QTableWidgetItem(str(a['alert_id'])))
            tbl.setItem(row, 1, QTableWidgetItem(a['source']))
            tbl.setItem(row, 2, QTableWidgetItem(a['alert_type']))
            tbl.setItem(row, 3, QTableWidgetItem(a['severity']))
            tbl.setItem(row, 4, QTableWidgetItem(str(a['destination_ip'])))
            tbl.setItem(row, 5, QTableWidgetItem(a['status']))

        layout.addWidget(tbl)
        self.stack.addWidget(page)

    # --- TAB 4: INCIDENTS ---
    def init_incidents_tab(self):
        page = QWidget()
        page.setStyleSheet("background-color: #0b0f19; color: #f8fafc; padding: 20px;")
        layout = QVBoxLayout(page)

        header = QLabel("Incident Response & Forensic Tracking")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #06b6d4;")
        layout.addWidget(header)

        tbl = QTableWidget()
        tbl.setColumnCount(5)
        tbl.setHorizontalHeaderLabels(["Incident #", "Title", "Severity", "Status", "Assigned Lead"])
        tbl.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        tbl.setStyleSheet("background-color: #0f172a; gridline-color: #1e293b; color: #e2e8f0;")

        incs = self.db.fetch_all("SELECT * FROM incidents")
        tbl.setRowCount(len(incs))
        for row, inc in enumerate(incs):
            tbl.setItem(row, 0, QTableWidgetItem(inc['incident_number']))
            tbl.setItem(row, 1, QTableWidgetItem(inc['title']))
            tbl.setItem(row, 2, QTableWidgetItem(inc['severity']))
            tbl.setItem(row, 3, QTableWidgetItem(inc['status']))
            tbl.setItem(row, 4, QTableWidgetItem(inc['assigned_to']))

        layout.addWidget(tbl)
        self.stack.addWidget(page)

    # --- TAB 5: RISK ENGINE ---
    def init_risk_tab(self):
        page = QWidget()
        page.setStyleSheet("background-color: #0b0f19; color: #f8fafc; padding: 20px;")
        layout = QVBoxLayout(page)

        header = QLabel("Explainable Risk Scoring Algorithm (0 - 100)")
        header.setStyleSheet("font-size: 18px; font-weight: bold; color: #06b6d4;")
        layout.addWidget(header)

        calc_box = QGroupBox("Dynamic Risk Factor Calculator")
        calc_box.setStyleSheet("color: #e2e8f0; font-weight: bold;")
        calc_layout = QGridLayout(calc_box)

        self.r_sev = QComboBox()
        self.r_sev.addItems(["Critical (25 pts)", "High (20 pts)", "Medium (12 pts)", "Low (5 pts)"])
        self.r_conf = QSpinBox()
        self.r_conf.setRange(0, 100)
        self.r_conf.setValue(90)
        self.r_asset = QComboBox()
        self.r_asset.addItems(["Domain Controller (20 pts)", "Core Database (18 pts)", "Internal Server (12 pts)", "Workstation (6 pts)"])

        calc_layout.addWidget(QLabel("Base Severity:"), 0, 0)
        calc_layout.addWidget(self.r_sev, 0, 1)
        calc_layout.addWidget(QLabel("Confidence (%):"), 1, 0)
        calc_layout.addWidget(self.r_conf, 1, 1)
        calc_layout.addWidget(QLabel("Asset Criticality:"), 2, 0)
        calc_layout.addWidget(self.r_asset, 2, 1)

        self.score_display = QLabel("Total Risk Score: 85 / 100 [CRITICAL]")
        self.score_display.setStyleSheet("font-size: 18px; color: #ef4444; font-weight: bold; margin-top: 10px;")
        calc_layout.addWidget(self.score_display, 3, 0, 1, 2)

        def update_risk():
            sev_pts = 25 if "Critical" in self.r_sev.currentText() else (20 if "High" in self.r_sev.currentText() else 12)
            conf_pts = int((self.r_conf.value() / 100.0) * 20.0)
            asset_pts = 20 if "Domain" in self.r_asset.currentText() else (18 if "Database" in self.r_asset.currentText() else 12)
            tot = min(100, sev_pts + conf_pts + asset_pts + 15) # base + freq
            tier = "CRITICAL" if tot >= 75 else ("HIGH" if tot >= 50 else "MEDIUM")
            col = "#ef4444" if tot >= 75 else ("#f59e0b" if tot >= 50 else "#10b981")
            self.score_display.setText(f"Total Risk Score: {tot} / 100 [{tier}]")
            self.score_display.setStyleSheet(f"font-size: 18px; color: {col}; font-weight: bold; margin-top: 10px;")

        self.r_sev.currentIndexChanged.connect(update_risk)
        self.r_conf.valueChanged.connect(update_risk)
        self.r_asset.currentIndexChanged.connect(update_risk)

        layout.addWidget(calc_box)
        layout.addStretch()
        self.stack.addWidget(page)

# ==========================================
# 4. MAIN ENTRY POINT
# ==========================================
def main():
    app = QApplication(sys.argv)
    window = SOCDesktopApp()
    window.show()
    sys.exit(app.exec())

if __name__ == "__main__":
    main()
`
  },
  'database/db_manager.py': {
    description: 'Dual-mode database connector: auto-uses SQLite (zero-config) or MySQL if present',
    code: `"""
Database Architecture: database/db_manager.py
Auto-fallback: Connects to MySQL if available; otherwise uses Python's built-in SQLite.
Zero configuration needed.
"""

import os
import sqlite3
from typing import List, Dict, Any, Optional

class DatabaseManager:
    def __init__(self):
        self.db_type = "sqlite"
        self.sqlite_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "defender_soc.db")

        # Try MySQL if configured, otherwise fallback to SQLite
        if os.getenv("USE_MYSQL") == "1":
            try:
                import pymysql
                self.conn_mysql = pymysql.connect(
                    host=os.getenv("MYSQL_HOST", "localhost"),
                    user=os.getenv("MYSQL_USER", "root"),
                    password=os.getenv("MYSQL_PASSWORD", ""),
                    database=os.getenv("MYSQL_DB", "defender_soc"),
                    charset="utf8mb4",
                    autocommit=True
                )
                self.db_type = "mysql"
                print("[*] Database: Connected to MySQL Server.")
            except Exception:
                print("[!] MySQL unreachable. Falling back to built-in SQLite.")
                self.db_type = "sqlite"

        if self.db_type == "sqlite":
            print(f"[*] Database: Using local SQLite database at {self.sqlite_path}")

    def get_connection(self):
        if self.db_type == "sqlite":
            conn = sqlite3.connect(self.sqlite_path)
            conn.row_factory = sqlite3.Row
            return conn
        return self.conn_mysql

    def _normalize_sql(self, sql: str) -> str:
        if self.db_type == "sqlite":
            return sql.replace("%s", "?")
        return sql

    def fetch_all(self, sql: str, params: Optional[tuple] = None) -> List[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.cursor()
            cur.execute(self._normalize_sql(sql), params or ())
            rows = cur.fetchall()
            return [dict(row) for row in rows]
        finally:
            if self.db_type == "sqlite":
                conn.close()

    def fetch_one(self, sql: str, params: Optional[tuple] = None) -> Optional[Dict[str, Any]]:
        conn = self.get_connection()
        try:
            cur = conn.cursor()
            cur.execute(self._normalize_sql(sql), params or ())
            row = cur.fetchone()
            return dict(row) if row else None
        finally:
            if self.db_type == "sqlite":
                conn.close()

    def execute(self, sql: str, params: Optional[tuple] = None) -> int:
        conn = self.get_connection()
        try:
            cur = conn.cursor()
            cur.execute(self._normalize_sql(sql), params or ())
            if self.db_type == "sqlite":
                conn.commit()
            return cur.lastrowid or 0
        finally:
            if self.db_type == "sqlite":
                conn.close()

    def init_database(self):
        conn = self.get_connection()
        try:
            cur = conn.cursor()
            cur.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    user_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    email TEXT NOT NULL,
                    role TEXT DEFAULT 'SOC_ANALYST'
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS iocs (
                    ioc_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ioc_type TEXT NOT NULL,
                    ioc_value TEXT NOT NULL UNIQUE,
                    threat_type TEXT NOT NULL,
                    confidence INTEGER DEFAULT 85,
                    severity TEXT DEFAULT 'High',
                    risk_score INTEGER DEFAULT 75,
                    status TEXT DEFAULT 'Active',
                    source TEXT DEFAULT 'Internal Feed',
                    description TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    source TEXT NOT NULL,
                    alert_type TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    description TEXT,
                    source_ip TEXT,
                    destination_ip TEXT,
                    status TEXT DEFAULT 'New',
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    raw_log TEXT
                )
            """)
            cur.execute("""
                CREATE TABLE IF NOT EXISTS incidents (
                    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    incident_number TEXT UNIQUE NOT NULL,
                    title TEXT NOT NULL,
                    severity TEXT DEFAULT 'High',
                    status TEXT DEFAULT 'New',
                    assigned_to TEXT DEFAULT 'analyst.chen'
                )
            """)
            if self.db_type == "sqlite":
                conn.commit()

            cur.execute("SELECT COUNT(*) FROM iocs")
            if cur.fetchone()[0] == 0:
                cur.executemany("""
                    INSERT INTO iocs (ioc_type, ioc_value, threat_type, confidence, severity, risk_score, source, description)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """, [
                    ('IPv4', '185.220.101.5', 'Command and Control', 95, 'Critical', 94, 'Zeek Network Tap', 'Cobalt Strike C2 server'),
                    ('Domain', 'secure-banking-verify-login.cc', 'Phishing', 88, 'High', 82, 'AlienVault OTX', 'Credential harvesting landing page'),
                    ('SHA256', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', 'Ransomware', 99, 'Critical', 98, 'VirusTotal', 'BlackCat / ALPHV payload hash')
                ])
                if self.db_type == "sqlite":
                    conn.commit()
        finally:
            if self.db_type == "sqlite":
                conn.close()
`
  }
};

export const PythonCodeModal: React.FC<PythonCodeModalProps> = ({ isOpen, onClose }) => {
  const [activeFile, setActiveFile] = useState<string>('run_desktop_app.py');
  const [copied, setCopied] = useState<boolean>(false);

  if (!isOpen) return null;

  const currentFileData = PYTHON_FILES[activeFile] || PYTHON_FILES['run_desktop_app.py'];

  const handleCopyCode = () => {
    navigator.clipboard.writeText(currentFileData.code);
    setCopied(true);
    setTimeout(() => setCopied(false), 1500);
  };

  const handleDownloadFile = () => {
    const blob = new Blob([currentFileData.code], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = activeFile.split('/').pop() || 'run_desktop_app.py';
    link.click();
  };

  return (
    <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-sm z-50 flex items-center justify-center p-4">
      <div className="bg-slate-900 border border-slate-700 rounded-xl w-full max-w-5xl h-[85vh] flex flex-col shadow-2xl overflow-hidden font-mono text-xs">
        {/* Modal Top Bar */}
        <div className="p-4 border-b border-slate-800 flex items-center justify-between bg-slate-950">
          <div className="flex items-center space-x-2.5">
            <div className="p-1.5 rounded-lg bg-emerald-950 border border-emerald-800 text-emerald-400">
              <Code2 className="w-5 h-5" />
            </div>
            <div>
              <div className="font-bold text-slate-100 flex items-center space-x-2">
                <span>Python / PyQt6 Desktop Application Code</span>
                <span className="text-[10px] px-2 py-0.2 rounded bg-emerald-950 text-emerald-400 border border-emerald-800">
                  READY TO RUN
                </span>
              </div>
              <p className="text-[11px] text-slate-400">
                Single self-contained script with built-in SQLite database — zero external server configuration required!
              </p>
            </div>
          </div>

          <div className="flex items-center space-x-2">
            <button
              onClick={handleDownloadFile}
              className="px-3 py-1.5 rounded-lg bg-emerald-700 hover:bg-emerald-600 text-slate-950 font-bold flex items-center space-x-1.5 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download {activeFile}</span>
            </button>
            <button onClick={onClose} className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-slate-200">
              <X className="w-5 h-5" />
            </button>
          </div>
        </div>

        {/* Body */}
        <div className="flex flex-1 overflow-hidden">
          {/* File Selector */}
          <div className="w-64 bg-slate-950 border-r border-slate-800 p-3 space-y-1 overflow-y-auto">
            <div className="text-[10px] text-slate-500 uppercase tracking-wider px-2 py-1 font-bold">
              Available Files
            </div>

            {Object.keys(PYTHON_FILES).map((fileName) => {
              const isSelected = activeFile === fileName;
              return (
                <button
                  key={fileName}
                  onClick={() => setActiveFile(fileName)}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg flex items-center space-x-2 transition-colors ${
                    isSelected
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold'
                      : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                  }`}
                >
                  <FileCode className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="truncate">{fileName}</span>
                </button>
              );
            })}

            <div className="pt-4 mt-4 border-t border-slate-800/80 px-2 space-y-2 text-[11px] text-slate-400">
              <div className="font-bold text-slate-300">Run in PowerShell:</div>
              <div className="p-2 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[10px]">
                pip install PyQt6<br />
                python run_desktop_app.py
              </div>
            </div>
          </div>

          {/* Code Viewer */}
          <div className="flex-1 flex flex-col bg-slate-900 overflow-hidden">
            <div className="p-3 border-b border-slate-800 bg-slate-950/60 flex items-center justify-between">
              <div>
                <span className="font-bold text-slate-200">{activeFile}</span>
                <span className="text-[11px] text-slate-400 ml-3">— {currentFileData.description}</span>
              </div>
              <button
                onClick={handleCopyCode}
                className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 flex items-center space-x-1 border border-slate-700 transition-colors text-[11px]"
              >
                {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                <span>{copied ? 'Copied to Clipboard' : 'Copy All Code'}</span>
              </button>
            </div>

            <div className="flex-1 p-4 overflow-auto bg-slate-950 text-slate-200">
              <pre className="font-mono text-xs leading-relaxed whitespace-pre font-normal">
                {currentFileData.code}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
