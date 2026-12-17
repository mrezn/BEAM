from __future__ import annotations

import importlib.util
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[1]
CLOUD_DB_DIR = ROOT / "environment" / "services" / "cloud-db"
SHARED_SERVICE_DIR = ROOT / "environment" / "services" / "shared"


def test_cloud_db_indexes_latest_records_by_sensor(tmp_path, monkeypatch):
    monkeypatch.setenv("DB_PATH", str(tmp_path / "telemetry.db"))
    monkeypatch.syspath_prepend(str(CLOUD_DB_DIR))
    monkeypatch.syspath_prepend(str(SHARED_SERVICE_DIR))

    module_name = "cloud_db_app_index_test"
    spec = importlib.util.spec_from_file_location(module_name, CLOUD_DB_DIR / "app.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    try:
        spec.loader.exec_module(module)
        module.init_db()

        expected = {
            "telemetry": "idx_telemetry_sensor_id_id",
            "summaries": "idx_summaries_sensor_id_id",
        }
        for table, index_name in expected.items():
            indexes = {
                row[1]
                for row in module.connection.execute(f"PRAGMA index_list({table})").fetchall()
            }
            assert index_name in indexes

            payload_column = "summary_json" if table == "summaries" else "payload_json"
            query_plan = module.connection.execute(
                f"EXPLAIN QUERY PLAN SELECT {payload_column} FROM {table} "
                "WHERE sensor_id = ? ORDER BY id DESC LIMIT ?",
                ("sen4", 100),
            ).fetchall()
            assert any(index_name in str(row) for row in query_plan)
    finally:
        connection = getattr(module, "connection", None)
        if connection is not None:
            connection.close()
        sys.modules.pop(module_name, None)
