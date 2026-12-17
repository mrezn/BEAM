import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_app(monkeypatch, tmp_path):
    monkeypatch.setenv("LOG_PATH", str(tmp_path / "events.jsonl"))
    monkeypatch.setenv("QUARANTINE_PATH", str(tmp_path / "q.jsonl"))
    monkeypatch.syspath_prepend(str(ROOT / "environment" / "services" / "shared"))
    spec = importlib.util.spec_from_file_location("cloud_logger_app", ROOT / "environment/services/cloud-logger/app.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_tail_reads_only_last_events(monkeypatch, tmp_path):
    app = _load_app(monkeypatch, tmp_path)
    app.TAIL_BLOCK_BYTES = 128  # force many backward blocks
    with open(tmp_path / "events.jsonl", "w") as handle:
        for i in range(2000):
            handle.write(json.dumps({"i": i, "pad": "x" * (i % 37)}) + "\n")
    events = app.tail_events(50)
    assert [e["i"] for e in events] == list(range(1950, 2000))
    assert [e["i"] for e in app.tail_events(1)] == [1999]
    assert len(app.tail_events(10**9)) == 2000
    assert app.tail_events(0) == []
    assert app.tail_quarantine(5) == []
