"""Exercise the SQLite library loaded by the application inside a Linux image."""

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import sys
from tempfile import TemporaryDirectory


def verify_database(db: sqlite3.Connection, backup: Path) -> None:
    assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
    for version in (3, 4, 5):
        table = f"messages{version}"
        options = ", prefix='2 3'" if version == 5 else ""
        db.execute(f"CREATE VIRTUAL TABLE {table} USING fts{version}(body{options})")
        db.executemany(f"INSERT INTO {table}(body) VALUES (?)", [("cluster stable",), ("service healthy",)])
        rows = db.execute(f"SELECT body FROM {table} WHERE {table} MATCH ?", ("serv*",))
        assert rows.fetchall() == [("service healthy",)]

    # The upstream FTS5 fix passes a typed cursor to highlight(). SQL sees NULL.
    result = db.execute(
        "SELECT highlight(messages5, 0, '[', ']'), typeof(messages5) FROM messages5 WHERE messages5 MATCH 'serv*'"
    )
    assert result.fetchall() == [("[service] healthy", "null")]
    db.execute("CREATE VIRTUAL TABLE regions USING rtree(id, minx, maxx, miny, maxy)")
    db.execute("INSERT INTO regions VALUES(1, 0, 8, 0, 8)")
    assert db.execute("SELECT id FROM regions WHERE maxx >= 5").fetchall() == [(1,)]
    join = db.execute("SELECT a.i, b.i FROM (SELECT 1 AS i) a RIGHT JOIN (SELECT 2 AS i) b ON a.i = b.i")
    assert join.fetchall() == [(None, 2)]
    db.execute("CREATE TABLE sessions (id INTEGER PRIMARY KEY, name TEXT, size INTEGER AS (length(name)))")
    db.execute("INSERT INTO sessions (id, name) VALUES (1, 'on call')")
    db.execute("SAVEPOINT edit")
    db.execute("UPDATE sessions SET name = 'archived'")
    db.execute("ROLLBACK TO edit")
    db.commit()
    db.execute("VACUUM")
    restored = sqlite3.connect(backup)
    try:
        db.backup(restored)
        assert restored.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert restored.execute("SELECT * FROM sessions").fetchall() == [(1, "on call", 7)]
        assert restored.execute("SELECT body FROM messages5 WHERE messages5 MATCH 'stable'").fetchall() == [
            ("cluster stable",)
        ]
    finally:
        restored.close()


def main() -> None:
    if not __debug__:
        raise SystemExit("Run the verifier without Python optimization so assertions are active")
    assert os.getuid() != 0, "Run as the image's default unprivileged user"
    paths = {line.split()[-1] for line in Path("/proc/self/maps").read_text().splitlines() if "libsqlite3.so" in line}
    assert len(paths) == 1, "Expected exactly one mapped SQLite library"
    library = Path(paths.pop())
    with TemporaryDirectory() as temp:
        db = sqlite3.connect(Path(temp) / "state.db")
        try:
            options = sorted(row[0] for row in db.execute("PRAGMA compile_options"))
            assert {"ENABLE_FTS5", "ENABLE_SESSION", "ENABLE_COLUMN_METADATA", "ENABLE_RTREE"} <= set(options)
            assert not db.execute("SELECT name FROM pragma_function_list WHERE name='sha1_query'").fetchall()
            assert not db.execute("SELECT name FROM pragma_module_list WHERE name='qrf'").fetchall()
            verify_database(db, Path(temp) / "restored.db")
        finally:
            db.close()
    print(
        json.dumps(
            {
                "python": sys.version.split()[0],
                "version": sqlite3.sqlite_version,
                "library": str(library),
                "sha256": hashlib.sha256(library.read_bytes()).hexdigest(),
                "options": options,
                "uid": os.getuid(),
                "result": "PASS",
            },
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
