"""Exercise the pinned http.client backport on a temporary stdlib copy only."""

import hashlib
import importlib.util
import io
import runpy
import sys
import sysconfig
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


BACKPORT = runpy.run_path(str(Path(__file__).resolve().parents[1] / "app" / "build" / "patch_python_stdlib.py"))


class HttpBackportTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.target = self.root / "http" / "client.py"
        self.target.parent.mkdir()
        self.stdlib = Path(sysconfig.get_path("stdlib"))
        self.enterContext(patch.object(sysconfig, "get_path", return_value=str(self.root)))

    def test_unreviewed_file_is_never_rewritten(self):
        self.target.write_bytes(b"unexpected source")
        with self.assertRaises((RuntimeError, KeyError)):
            BACKPORT["patch_http_client"]()
        self.assertEqual(self.target.read_bytes(), b"unexpected source")

    def test_response_lengths(self):
        hashes = BACKPORT["HTTP_CLIENT_HASHES"].get(sys.version_info[:2])
        source = self.stdlib / "http" / "client.py"
        if not hashes or not source.is_file() or hashlib.sha256(source.read_bytes()).hexdigest() not in hashes:
            self.skipTest("Requires a reviewed CPython image stdlib")
        self.target.write_bytes(source.read_bytes())
        BACKPORT["patch_http_client"]()
        BACKPORT["patch_http_client"]()
        self.assertEqual(hashlib.sha256(self.target.read_bytes()).hexdigest(), hashes[1])
        spec = importlib.util.spec_from_file_location("checked_client", self.target)
        client = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(client)

        def response(headers, body=b"ok"):
            data = b"HTTP/1.1 200 OK\r\n" + (headers + b"\r\n" if headers else b"") + b"\r\n" + body
            sock = type("MemorySocket", (), {"makefile": lambda *_: io.BytesIO(data)})()
            return client.HTTPResponse(sock)

        for headers in (b"Content-Length: 2\r\ncontent-length: 3", b"Content-Length: 2, 3"):
            with response(headers) as result, self.assertRaisesRegex(client.HTTPException, "conflicting"):
                result.begin()
        for headers in (b"", b"Content-Length: 2", b"Content-Length: 2\r\ncontent-length: 2,\t2 "):
            with response(headers) as result:
                result.begin()
                self.assertEqual(result.read(), b"ok")
        with response(b"Transfer-Encoding: chunked\r\nContent-Length: 2, 3", b"2\r\nok\r\n0\r\n\r\n") as result:
            result.begin()
            self.assertEqual(result.read(), b"ok")
