import json
import os
from pathlib import Path
import sys
from uuid import uuid4

import pytest
from psycopg import sql

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app import config, db


@pytest.fixture
def demo_paths(tmp_path, monkeypatch):
    policy_path = tmp_path / "policy.json"
    default = json.loads((config.SANDBOX / "policy_default.json").read_bytes())
    policy_path.write_text(json.dumps({**default, "version": 9}), encoding="utf-8")
    monkeypatch.setattr(config, "TRANSPORT", "stdio")
    monkeypatch.setattr(config, "POLICY_PATH", policy_path)
    postgres_url = os.getenv("SCANNER_TEST_POSTGRES_URL")
    if not postgres_url:
        pytest.skip("Set SCANNER_TEST_POSTGRES_URL to run PostgreSQL integration tests")
    monkeypatch.setattr(config, "DATABASE_URL", postgres_url)
    schema = f"clover_test_{uuid4().hex}"
    monkeypatch.setattr(db, "POSTGRES_SCHEMA", schema)
    monkeypatch.setenv("DEMO_FALLBACK_MODE", "offline")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    yield policy_path, default
    with db.open_postgres() as conn:
        conn.execute(sql.SQL("DROP SCHEMA IF EXISTS {} CASCADE").format(sql.Identifier(schema)))
