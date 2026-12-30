"""Tests for single-pod RAG profile configuration."""

import importlib
import json
import os
import sqlite3
import sys
from contextlib import closing

import pytest

_HERE = os.path.dirname(os.path.abspath(__file__))
_APP = os.path.dirname(_HERE)
if _APP not in sys.path:
    sys.path.insert(0, _APP)

import rag_store


@pytest.fixture(autouse=True)
def _restore_rag_env(monkeypatch):
    monkeypatch.delenv("RAG_PROFILES_JSON", raising=False)
    monkeypatch.delenv("RAG_DEFAULT_PROFILE", raising=False)
    importlib.reload(rag_store)
    yield
    monkeypatch.delenv("RAG_PROFILES_JSON", raising=False)
    monkeypatch.delenv("RAG_DEFAULT_PROFILE", raising=False)
    importlib.reload(rag_store)


def test_default_rag_profiles_do_not_require_embedding_dependencies():
    profiles = rag_store.get_profiles()

    assert "runbooks" in profiles
    assert "incidents" in profiles
    assert "architecture" in profiles
    assert profiles["runbooks"]["collection"] == "sre_sops"


def test_custom_rag_profile_from_env(monkeypatch):
    monkeypatch.setenv(
        "RAG_PROFILES_JSON",
        json.dumps(
            {
                "policy": {
                    "collection": "security_policy",
                    "topK": 7,
                    "description": "Internal security policy knowledge.",
                }
            }
        ),
    )
    importlib.reload(rag_store)

    profiles = rag_store.get_profiles()
    resolved = rag_store._resolve_profile("policy")

    assert profiles["policy"]["collection"] == "security_policy"
    assert resolved["top_k"] == 7
    assert resolved["name"] == "policy"


def test_disabled_rag_profile_reports_actual_collection(monkeypatch):
    monkeypatch.setenv("RAG_PROFILES_JSON", '{"policy":{"enabled":false,"collection":"policy"}}')
    assert rag_store._resolve_profile("policy")["name"] == "runbooks"
    assert rag_store._resolve_profile("policy")["collection"] == "sre_sops"


@pytest.fixture
def local_store(monkeypatch, tmp_path):
    monkeypatch.setattr(rag_store, "_RAG_STORE_PATH", str(tmp_path))
    monkeypatch.setattr(
        rag_store, "_embed", lambda texts: [[1.0, 0.0] if "DNS" in text else [0.0, 1.0] for text in texts]
    )
    return tmp_path


def test_local_search_upserts_and_isolates_profiles(local_store):
    docs = [
        {"id": "dns/runbook", "text": "DNS issue", "labels": ["network"], "title": "DNS"},
        {"id": "storage", "text": "Volume issue", "title": "Storage"},
    ]
    assert rag_store.index_documents(docs) == 2
    assert rag_store.index_documents([{"id": "dns/runbook", "text": "DNS recovery", "title": "DNS updated"}]) == 1
    assert rag_store.index_documents(docs[0:1], profile="incidents") == 1
    assert rag_store.get_stats()["total_chunks"] == 2
    assert rag_store.get_stats(profile="incidents")["total_chunks"] == 1
    assert [doc["text"] for doc in rag_store.retrieve("DNS")] == ["DNS recovery"]
    assert [doc["title"] for doc in rag_store.list_documents(profile="incidents")] == ["DNS"]
    assert [doc["labels"] for doc in rag_store.list_documents(profile="incidents")] == [["network"]]


def test_legacy_migration_retries_and_keeps_source_read_only(local_store, monkeypatch):
    legacy = local_store / "chroma.sqlite3"
    with closing(sqlite3.connect(legacy)) as conn:
        conn.executescript("""
            CREATE TABLE databases(id, name, tenant_id);
            CREATE TABLE collections(id, name, database_id);
            CREATE TABLE segments(id, scope, collection);
            CREATE TABLE embeddings(id INTEGER PRIMARY KEY, segment_id, embedding_id);
            CREATE TABLE embedding_metadata(id, key, string_value);
            INSERT INTO databases VALUES ('database', 'default_database', 'default_tenant');
            INSERT INTO collections VALUES ('runbooks', 'sre_sops', 'database');
            INSERT INTO segments VALUES ('metadata', 'METADATA', 'runbooks');
            INSERT INTO embeddings VALUES (1, 'metadata', 'legacy_dns');
            INSERT INTO embedding_metadata VALUES (1, 'chroma:document', 'DNS legacy text');
            INSERT INTO embedding_metadata VALUES (1, 'title', 'Imported runbook');
        """)
    original = legacy.read_bytes()

    def fail_embedding(texts):
        raise RuntimeError("embedding runtime unavailable")

    with monkeypatch.context() as failing:
        failing.setattr(rag_store, "_embed", fail_embedding)
        assert "embedding runtime unavailable" in rag_store.get_stats()["error"]
    assert rag_store.get_stats()["total_chunks"] == 1
    assert [hit["title"] for hit in rag_store.retrieve("DNS")] == ["Imported runbook"]
    assert rag_store.list_documents()[0]["id"] == "legacy_dns"
    assert rag_store.delete_all()
    assert rag_store.get_stats()["total_chunks"] == 0
    assert legacy.read_bytes() == original
