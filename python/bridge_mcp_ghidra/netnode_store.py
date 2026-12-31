#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""SQLite-backed netnode-style key/value store.

IDA's netnode database keeps a named value per node, optional ``supval``
key/value pairs and a binary blob. This module offers the same shape in one
SQLite file so the bridge can persist annotations and signature libraries
between sessions.

The database lives in ``$GHIDRA_MCP_DATA_DIR`` when set, otherwise in
``~/.ghidra-mcp/data``; one file per namespace (``netnode_<namespace>.db``).
Values are stored as JSON; blobs as raw bytes.
"""
import hashlib
import json
import os
import sqlite3
import threading
from typing import Any, Dict, List, Optional

#: Environment variable that overrides where netnode databases are kept.
DATA_DIR_ENV = "GHIDRA_MCP_DATA_DIR"

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS netnodes (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT UNIQUE NOT NULL,
        value       TEXT,
        altval      INTEGER DEFAULT 0,
        created_at  TEXT DEFAULT (datetime('now')),
        updated_at  TEXT DEFAULT (datetime('now'))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS supvals (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        node_id     INTEGER NOT NULL,
        key         TEXT NOT NULL,
        value       TEXT,
        FOREIGN KEY (node_id) REFERENCES netnodes(id) ON DELETE CASCADE,
        UNIQUE(node_id, key)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS blobs (
        node_id     INTEGER PRIMARY KEY,
        data        BLOB,
        size        INTEGER DEFAULT 0,
        sha256      TEXT,
        FOREIGN KEY (node_id) REFERENCES netnodes(id) ON DELETE CASCADE
    )
    """,
    "CREATE INDEX IF NOT EXISTS idx_netnodes_name ON netnodes(name)",
    "CREATE INDEX IF NOT EXISTS idx_supvals_key ON supvals(key)",
)


class NetnodeStore:
    """Named nodes with JSON values, supvals and blobs in SQLite."""

    def __init__(self, namespace: str = "default", db_path: Optional[str] = None):
        self.namespace = namespace
        self._lock = threading.RLock()
        self._db_path = db_path or self._default_db_path()
        directory = os.path.dirname(self._db_path)
        if directory:
            os.makedirs(directory, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, timeout=10, check_same_thread=False)
        self._conn.execute("PRAGMA foreign_keys = ON")
        with self._lock:
            for statement in _SCHEMA:
                self._conn.execute(statement)
            self._conn.commit()
        self._stats = {
            "values_set": 0,
            "values_get": 0,
            "supvals_set": 0,
            "supvals_get": 0,
            "blobs_set": 0,
            "blobs_get": 0,
        }

    @staticmethod
    def default_data_dir() -> str:
        """Directory holding netnode databases (``GHIDRA_MCP_DATA_DIR`` or default)."""
        base = os.environ.get(DATA_DIR_ENV, "").strip()
        if base:
            return base
        return os.path.join(os.path.expanduser("~"), ".ghidra-mcp", "data")

    def _default_db_path(self) -> str:
        return os.path.join(self.default_data_dir(), f"netnode_{self.namespace}.db")

    # -- serialization -----------------------------------------------------

    @staticmethod
    def _serialize(value: Any) -> Optional[str]:
        if value is None:
            return None
        try:
            return json.dumps(value, ensure_ascii=False)
        except TypeError:
            return json.dumps(str(value), ensure_ascii=False)

    @staticmethod
    def _deserialize(text: Optional[str]) -> Any:
        if text is None:
            return None
        try:
            return json.loads(text)
        except (TypeError, ValueError):
            return text

    # -- nodes -------------------------------------------------------------

    def _node_id(self, name: str) -> Optional[int]:
        with self._lock:
            row = self._conn.execute(
                "SELECT id FROM netnodes WHERE name = ?", (name,)
            ).fetchone()
        return row[0] if row else None

    def ensure_node(self, name: str, altval: int = 0) -> int:
        """Return the node id for ``name``, creating the node when needed."""
        with self._lock:
            self._conn.execute(
                "INSERT OR IGNORE INTO netnodes (name, altval) VALUES (?, ?)",
                (name, altval),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT id FROM netnodes WHERE name = ?", (name,)
            ).fetchone()
        return int(row[0])

    def exists(self, name: str) -> bool:
        return self._node_id(name) is not None

    def delete(self, name: str) -> bool:
        node_id = self._node_id(name)
        if node_id is None:
            return False
        with self._lock:
            self._conn.execute("DELETE FROM blobs WHERE node_id = ?", (node_id,))
            self._conn.execute("DELETE FROM supvals WHERE node_id = ?", (node_id,))
            self._conn.execute("DELETE FROM netnodes WHERE id = ?", (node_id,))
            self._conn.commit()
        return True

    # -- values ------------------------------------------------------------

    def set_value(self, name: str, value: Any) -> bool:
        node_id = self.ensure_node(name)
        with self._lock:
            self._conn.execute(
                "UPDATE netnodes SET value = ?, updated_at = datetime('now') WHERE id = ?",
                (self._serialize(value), node_id),
            )
            self._conn.commit()
        self._stats["values_set"] += 1
        return True

    def get_value(self, name: str, default: Any = None) -> Any:
        self._stats["values_get"] += 1
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM netnodes WHERE name = ?", (name,)
            ).fetchone()
        if not row or row[0] is None:
            return default
        return self._deserialize(row[0])

    # -- supvals -----------------------------------------------------------

    def set_supval(self, name: str, key: str, value: Any) -> bool:
        node_id = self.ensure_node(name)
        with self._lock:
            self._conn.execute(
                "INSERT INTO supvals (node_id, key, value) VALUES (?, ?, ?) "
                "ON CONFLICT(node_id, key) DO UPDATE SET value = excluded.value",
                (node_id, key, self._serialize(value)),
            )
            self._conn.commit()
        self._stats["supvals_set"] += 1
        return True

    def get_supval(self, name: str, key: str, default: Any = None) -> Any:
        self._stats["supvals_get"] += 1
        node_id = self._node_id(name)
        if node_id is None:
            return default
        with self._lock:
            row = self._conn.execute(
                "SELECT value FROM supvals WHERE node_id = ? AND key = ?",
                (node_id, key),
            ).fetchone()
        if not row or row[0] is None:
            return default
        return self._deserialize(row[0])

    def search_by_supval(self, key: str, value: Any) -> List[str]:
        """Names of nodes whose supval ``key`` equals ``value``."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT n.name, s.value FROM netnodes n "
                "JOIN supvals s ON n.id = s.node_id WHERE s.key = ?",
                (key,),
            ).fetchall()
        return [name for name, stored in rows if self._deserialize(stored) == value]

    # -- blobs -------------------------------------------------------------

    def set_blob(self, name: str, data: bytes) -> bool:
        node_id = self.ensure_node(name)
        digest = hashlib.sha256(data).hexdigest()
        with self._lock:
            self._conn.execute(
                "INSERT INTO blobs (node_id, data, size, sha256) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(node_id) DO UPDATE SET data = excluded.data, "
                "size = excluded.size, sha256 = excluded.sha256",
                (node_id, data, len(data), digest),
            )
            self._conn.commit()
        self._stats["blobs_set"] += 1
        return True

    def get_blob(self, name: str) -> Optional[bytes]:
        self._stats["blobs_get"] += 1
        node_id = self._node_id(name)
        if node_id is None:
            return None
        with self._lock:
            row = self._conn.execute(
                "SELECT data FROM blobs WHERE node_id = ?", (node_id,)
            ).fetchone()
        if not row or row[0] is None:
            return None
        return bytes(row[0])

    # -- introspection -----------------------------------------------------

    def get_size(self) -> Dict[str, int]:
        with self._lock:
            nodes = self._conn.execute("SELECT COUNT(*) FROM netnodes").fetchone()[0]
            supvals = self._conn.execute("SELECT COUNT(*) FROM supvals").fetchone()[0]
            blobs = self._conn.execute("SELECT COUNT(*) FROM blobs").fetchone()[0]
            blob_bytes = self._conn.execute(
                "SELECT COALESCE(SUM(size), 0) FROM blobs"
            ).fetchone()[0]
        return {
            "nodes": nodes,
            "supvals": supvals,
            "blobs": blobs,
            "blob_size_bytes": blob_bytes,
        }

    def get_stats(self) -> Dict[str, Any]:
        return {
            "namespace": self.namespace,
            "db_path": self._db_path,
            "ops": dict(self._stats),
        }

    def close(self) -> None:
        with self._lock:
            self._conn.close()
