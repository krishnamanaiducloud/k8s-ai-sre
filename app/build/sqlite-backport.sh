#!/bin/sh
# Alpine v3.25 main/sqlite 3.54.1-r1, aports ddb607fc6a9760030870a64faf14e207f5aa8b4c.
# Review the vendor recipe and remove the backport once Alpine ships the upstream fix.
set -eu
export LC_ALL=C
tar -xzf source.tgz
cd sqlite-autoconf-3540100

# Keep the existing Alpine shell patch. Only the SQLite library ships in the image.
patch --batch --fuzz=0 -p1 < ../alpine.patch
# SQLite 3504ed01978e059f6cdc1610d91e6ce77b59cd2b changes one FTS5 code hunk.
# Relocate it to the amalgamation and verify the entire resulting file.
sed -n '/^@@ -2995,7 +2995,11 @@ static void fts5ApiCallback(/,/^diff --git /{
  /^diff --git /d
  s/^@@ -2995,7 +2995,11 @@/@@ -264793,7 +264793,11 @@/
  p
}' ../upstream.patch > fts5.patch
patch --batch --fuzz=0 sqlite3.c < fts5.patch
echo '056a79aa88b91dd0e10cb136b9151ddc45e0f53a0c65cfcc58f4752b5b8ba409  sqlite3.c' | sha256sum -c -

# Apply only the upstream C changes to the amalgamation. This excludes test
# fixtures, metadata and the optional SHA1 and QRF extensions absent from it.
# CVE-2026-154741 builds on 152923. The fix for 154740 also covers 154742.
python3 -IB - <<'PY'
from pathlib import Path
import re

source = Path("sqlite3.c")
sql = source.read_text()
expected = {
    156328: 2, 156329: 1, 156330: 1, 156331: 2, 156333: 1,
    156334: 2, 156335: 1, 154741: 3, 154740: 3, 154739: 5,
}
for advisory, count in expected.items():
    patch = Path(f"../{advisory}.patch").read_text()
    applied = 0
    for change in patch.split("diff --git ")[1:]:
        if not re.match(r"a/(?:src|ext/(?:fts5|fts3|rtree))/[^/]+\.[ch] ", change):
            continue
        for hunk in change.split("\n@@ -")[1:]:
            header, _, body = hunk.partition("\n")
            # Two context differences between the upstream tree and 3.54.1.
            if advisory == 156334:
                body = body.replace("assert( pCsr->nRowAvg>0 ); \n", "assert( pCsr->nRowAvg>0 );\n")
            if advisory == 154739 and header.startswith("949,"):
                body = body.replace(" bBadkey = 1;", " *pbBadkey = 1;")
            lines = body.splitlines(keepends=True)
            before = "".join(line[1:] for line in lines if line.startswith((" ", "-")))
            after = "".join(line[1:] for line in lines if line.startswith((" ", "+")))
            if not before or sql.count(before) != 1:
                raise SystemExit(f"SQLite {advisory} source mismatch at {header}")
            sql = sql.replace(before, after, 1)
            applied += 1
    if applied != count:
        raise SystemExit(f"SQLite {advisory} expected {count} code hunks, got {applied}")
source.write_text(sql)
PY
echo 'b1558d217c538d739cc0eee673ad7959270897d3f92ba9e77d0dce39cd342c2f  sqlite3.c' | sha256sum -c -

# Match the feature flags from Alpine's APKBUILD. Retain ELF hardening.
export CFLAGS="-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
-DSQLITE_ENABLE_FTS3_PARENTHESIS -DSQLITE_ENABLE_COLUMN_METADATA \
-DSQLITE_SECURE_DELETE -DSQLITE_ENABLE_UNLOCK_NOTIFY -DSQLITE_ENABLE_RTREE \
-DSQLITE_ENABLE_GEOPOLY -DSQLITE_USE_URI -DSQLITE_ENABLE_DBSTAT_VTAB \
-DSQLITE_SOUNDEX -DSQLITE_MAX_VARIABLE_NUMBER=250000"
export LDFLAGS="-Wl,-z,relro,-z,now -Wl,--as-needed"
./configure --prefix=/usr --enable-threadsafe --enable-readline \
    --with-readline-header=/usr/include/readline/readline.h \
    --enable-session --enable-static --enable-fts3 --enable-fts4 --enable-fts5 --soname=legacy
make libsqlite3.so
mkdir /out
sha256sum /usr/lib/libsqlite3.so.3.54.1 > /out/alpine.sha256
install -m 755 libsqlite3.so /out/libsqlite3.so.3.54.1
strip --strip-unneeded /out/libsqlite3.so.3.54.1
for variant in /usr/lib /out; do
    lib=$variant/libsqlite3.so.3.54.1
    readelf -d "$lib" | grep -F '(SONAME)' | grep -F '[libsqlite3.so.0]'
    nm -D --defined-only "$lib" | awk '{print $2,$3}' | sort > "/tmp/$(basename "$variant").abi"
done
diff -u /tmp/lib.abi /tmp/out.abi
ln -s libsqlite3.so.3.54.1 /out/libsqlite3.so.0
for variant in /usr/lib /out; do
    LD_LIBRARY_PATH="$variant" python3 -IB - <<'PY' > "/tmp/$(basename "$variant").options"
import sqlite3
assert sqlite3.sqlite_version == "3.54.1"
con = sqlite3.connect(":memory:")
for row in sorted(con.execute("PRAGMA compile_options")):
    print(row[0])
con.execute("CREATE VIRTUAL TABLE docs USING fts5(body)")
con.execute("INSERT INTO docs VALUES (?)", ("service ready",))
assert con.execute("SELECT body FROM docs WHERE docs MATCH 'ready'").fetchall() == [("service ready",)]
con.execute("CREATE VIRTUAL TABLE messages USING fts5(body, prefix='2 3')")
con.execute("INSERT INTO messages VALUES ('service ready')")
assert con.execute(
    "SELECT highlight(messages, 0, '[', ']') FROM messages WHERE messages MATCH 'serv*'"
).fetchone() == ("[service] ready",)
con.execute("CREATE VIRTUAL TABLE locations USING rtree(id, x1, x2, y1, y2)")
con.execute("INSERT INTO locations VALUES (1, 0, 1, 0, 1)")
assert con.execute("SELECT id FROM locations WHERE x2 >= 1").fetchall() == [(1,)]
con.commit()
con.execute("VACUUM")
assert con.execute("PRAGMA integrity_check").fetchone() == ("ok",)
PY
done
diff -u /tmp/lib.options /tmp/out.options
echo 'SQLite backport verified against Alpine ABI, compile options, FTS5 and integrity check'
