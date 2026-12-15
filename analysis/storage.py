import csv
import json
import math
import sqlite3
from pathlib import Path


def _json_safe(value):
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {key: _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


class NyxStorage:
    def __init__(self, database_path="nyx.db"):
        self.database_path = Path(database_path)
        self.database_path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(str(self.database_path))
        self.connection.row_factory = sqlite3.Row
        self._create_schema()

    def _create_schema(self):
        self.connection.executescript("""
        CREATE TABLE IF NOT EXISTS captures (
            capture_id INTEGER PRIMARY KEY AUTOINCREMENT,
            start_time TEXT NOT NULL,
            end_time TEXT,
            total_packets INTEGER DEFAULT 0,
            total_bytes INTEGER DEFAULT 0,
            active_flows INTEGER DEFAULT 0,
            completed_flows INTEGER DEFAULT 0,
            capture_wall_clock_duration_seconds REAL,
            capture_active_packet_observation_duration_seconds REAL,
            whole_capture_packet_rate_per_second REAL,
            capture_active_observation_packet_rate_per_second REAL
        );
        CREATE TABLE IF NOT EXISTS flows (
            flow_id INTEGER PRIMARY KEY,
            capture_id INTEGER,
            protocol TEXT,
            endpoint_1 TEXT,
            endpoint_2 TEXT,
            first_seen TEXT,
            last_seen TEXT,
            packet_count INTEGER,
            total_bytes INTEGER,
            payload_bytes INTEGER,
            source_ip TEXT,
            source_port INTEGER,
            destination_ip TEXT,
            destination_port INTEGER,
            inbound_bytes INTEGER DEFAULT 0,
            outbound_bytes INTEGER DEFAULT 0,
            active_packet_observation_duration_seconds REAL,
            features_json TEXT,
            status TEXT,
            FOREIGN KEY(capture_id) REFERENCES captures(capture_id)
        );
        CREATE TABLE IF NOT EXISTS classifications (
            result_id INTEGER PRIMARY KEY AUTOINCREMENT,
            flow_id INTEGER,
            communication_type TEXT,
            confidence REAL,
            confidence_category TEXT,
            identified_service TEXT,
            evidence_json TEXT,
            created_at TEXT
        );
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            flow_key TEXT,
            alert_type TEXT,
            severity TEXT,
            description TEXT,
            evidence_json TEXT,
            timestamp TEXT
        );
        CREATE TABLE IF NOT EXISTS device_profiles (
            capture_id INTEGER NOT NULL,
            device_id TEXT NOT NULL,
            profile_json TEXT NOT NULL,
            PRIMARY KEY(capture_id, device_id),
            FOREIGN KEY(capture_id) REFERENCES captures(capture_id)
        );
        """)
        self._ensure_columns("captures", {
            "capture_wall_clock_duration_seconds": "REAL",
            "capture_active_packet_observation_duration_seconds": "REAL",
            "whole_capture_packet_rate_per_second": "REAL",
            "capture_active_observation_packet_rate_per_second": "REAL",
        })
        self._ensure_columns("flows", {
            "source_ip": "TEXT",
            "source_port": "INTEGER",
            "destination_ip": "TEXT",
            "destination_port": "INTEGER",
            "inbound_bytes": "INTEGER DEFAULT 0",
            "outbound_bytes": "INTEGER DEFAULT 0",
            "active_packet_observation_duration_seconds": "REAL",
        })
        self.connection.commit()

    def _ensure_columns(self, table, columns):
        existing = {
            row["name"]
            for row in self.connection.execute("PRAGMA table_info(" + table + ")")
        }
        for name, column_type in columns.items():
            if name not in existing:
                self.connection.execute(
                    "ALTER TABLE " + table + " ADD COLUMN " + name + " " + column_type
                )

    def start_capture(self, start_time):
        cursor = self.connection.execute(
            "INSERT INTO captures(start_time) VALUES (?)", (start_time,)
        )
        self.connection.commit()
        return int(cursor.lastrowid)

    def finish_capture(self, capture_id, summary):
        self.connection.execute(
            """UPDATE captures SET end_time=?, total_packets=?, total_bytes=?,
            active_flows=?, completed_flows=?, capture_wall_clock_duration_seconds=?,
            capture_active_packet_observation_duration_seconds=?,
            whole_capture_packet_rate_per_second=?,
            capture_active_observation_packet_rate_per_second=? WHERE capture_id=?""",
            (summary["capture_end"], summary["total_packets"], summary["total_bytes"],
             summary["active_flows"], summary["completed_flows"],
             summary.get("capture_wall_clock_duration_seconds"),
             summary.get("capture_active_packet_observation_duration_seconds"),
             summary.get("whole_capture_packet_rate_per_second"),
             summary.get("capture_active_observation_packet_rate_per_second"), capture_id),
        )
        self.connection.commit()

    def save_flow(self, capture_id, flow, features):
        def endpoint(value):
            return str(value)
        self.connection.execute(
            """INSERT OR REPLACE INTO flows
            (flow_id,capture_id,protocol,endpoint_1,endpoint_2,first_seen,last_seen,
             packet_count,total_bytes,payload_bytes,source_ip,source_port,destination_ip,
             destination_port,inbound_bytes,outbound_bytes,
             active_packet_observation_duration_seconds,features_json,status)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (flow["flow_id"], capture_id, flow["protocol"], endpoint(flow["endpoint_1"]),
             endpoint(flow["endpoint_2"]), str(flow["first_seen"]), str(flow["last_seen"]),
             flow["packets"], flow["bytes"], flow.get("payload_bytes", 0),
             flow.get("src_ip"), flow.get("src_port"), flow.get("dst_ip"),
             flow.get("dst_port"), features.get("inbound_bytes", 0),
             features.get("outbound_bytes", 0),
             features.get("active_packet_observation_duration_seconds"),
             json.dumps(_json_safe(features), default=str, allow_nan=False),
             flow["status"]),
        )
        self.connection.commit()

    def save_classification(self, intelligence):
        self.connection.execute(
            """INSERT INTO classifications
            (flow_id,communication_type,confidence,confidence_category,identified_service,evidence_json,created_at)
            VALUES (?,?,?,?,?,?,?)""",
            (intelligence["flow_id"], intelligence["predicted_communication_type"],
             intelligence["confidence"], intelligence["confidence_category"],
             intelligence["identified_service"]["service"],
             json.dumps(_json_safe(intelligence), default=str, allow_nan=False),
             __import__("datetime").datetime.now().isoformat()),
        )
        self.connection.commit()

    def save_alert(self, alert, flow_key=""):
        self.connection.execute(
            """INSERT INTO alerts(flow_key,alert_type,severity,description,evidence_json,timestamp)
            VALUES (?,?,?,?,?,?)""",
            (flow_key, alert["type"], alert["severity"], alert["description"],
             json.dumps(_json_safe(alert["evidence"]), default=str,
                        allow_nan=False), alert["timestamp"]),
        )
        self.connection.commit()

    def save_device_profiles(self, capture_id, profiles):
        rows = [
            (
                capture_id,
                profile["device_id"],
                json.dumps(_json_safe(profile), default=str, allow_nan=False),
            )
            for profile in profiles
        ]
        self.connection.executemany(
            """INSERT OR REPLACE INTO device_profiles
            (capture_id, device_id, profile_json) VALUES (?, ?, ?)""",
            rows,
        )
        self.connection.commit()

    def close(self):
        self.connection.close()


def export_json(path, payload):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(_json_safe(payload), handle, indent=2, default=str,
                  allow_nan=False)


def export_flow_features_csv(path, feature_rows):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    if not feature_rows:
        return
    fieldnames = list(feature_rows[0].keys())
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(feature_rows)


def export_alerts_csv(path, alerts):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fieldnames = ["type", "severity", "description", "evidence", "timestamp"]
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for alert in alerts:
            row = dict(alert)
            row["evidence"] = json.dumps(
                _json_safe(row["evidence"]), default=str, allow_nan=False
            )
            writer.writerow(row)
