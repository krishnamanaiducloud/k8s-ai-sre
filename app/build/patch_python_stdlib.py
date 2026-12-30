"""Apply CPython security changes at build time, verifying the upstream bytes."""

import hashlib
import sys
import sysconfig
from pathlib import Path


def update(filename, expected, changes, *, original=None):
    path = Path(sysconfig.get_path("stdlib")) / filename
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest == expected:
        return
    if original is not None and digest != original:
        raise RuntimeError(f"Unrecognized {filename} source. Review this Python release.")
    source = data.decode("utf-8")
    for old, new in changes:
        if source.count(old) != 1:
            raise RuntimeError(f"Recheck {filename} security backports for this Python release")
        source = source.replace(old, new, 1)
    if hashlib.sha256(source.encode()).hexdigest() != expected:
        raise RuntimeError(f"Unexpected {filename} contents. Review the new upstream version.")
    path.write_bytes(source.encode("utf-8"))
    for cached in (path.parent / "__pycache__").glob(path.stem + ".*.pyc"):
        cached.unlink()


# CVE-2026-147483, gh-163335. Only the reviewed parent or fixed bytes are accepted.
# 3.15 https://github.com/python/cpython/commit/095a8c223edea836e093e11c96bbc324a8e73ad8
# 3.14 https://github.com/python/cpython/commit/03cc8bb1ea4d62d069124cebba437e2c7145021c
HTTP_CLIENT_HASHES = {
    (3, 15): (
        "a7cbea0d057eb87747c590e88cbf8a24e2e35ca3bc26b99b69f21c91a0f1c857",
        "3fb24aa27018252f986a06f1269b8c8d237d502f6607299efb86d48b136382d5",
    ),
    (3, 14): (
        "922e97c46c5aa11c8e740b04fa6067a70387e990515f2eede82f9ba4463b8efd",
        "3b84db73b3554288c19dde9d73df2fb92803e68af6b4357e99c70ed4097aa44a",
    ),
}


def patch_http_client():
    original, fixed = HTTP_CLIENT_HASHES[sys.version_info[:2]]
    old = r'''        # NOTE: RFC 2616, S4.4, #3 says we ignore this if tr_enc is "chunked"
        self.length = None
        length = self.headers.get("content-length")
        if length is not None:
            # RFC 9112, section 5.1: optional whitespace (SP / HTAB) around
            # the field value is not part of the value.
            length = length.strip(' \t')
        if length and not self.chunked and _is_legal_content_length(length):'''
    new = r'''        lengths_csv = ",".join(self.headers.get_all("content-length", ()))
        # RFC 9112, section 5.1: optional whitespace (SP / HTAB) around
        # the field value is not part of the value.
        lengths = [v.strip(' \t') for v in lengths_csv.split(",")]
        length = lengths.pop() if lengths else ""
        if self.chunked:
            # NOTE: RFC 2616, S4.4, #3 says we ignore this if tr_enc is "chunked"
            self.length = None
        elif not all(v == length for v in lengths):
            # RFC 9112, section 6.3: An invalid Content-Length is an
            # unrecoverable error unless it's a comma-separated list of all
            # the same value.
            raise HTTPException(f"got conflicting Content-Length values")
        elif _is_legal_content_length(length):'''
    update("http/client.py", fixed, [(old, new)], original=original)


if __name__ == "__main__":
    patch_http_client()
    # CVE-2026-19552. The resulting ssl.py matches the CPython maintenance branch.
    # 3.15 5ae6ca4a8d4e44c6b82c95d559e80c3b52f939b6
    # 3.14 e71fc0b3e4b3c65630396a0dab7ca347ccb6ef62
    ssl_hashes = {
        (3, 15): "d456e596ad10944fcc15b9b38cb0df89cf714af5ebfbcdd4f3a07aba5ba1e0d5",
        (3, 14): "2b3ca918832caf77076ba0b16c3954515f43166cf55ef13530d0a294d3ec8826",
    }
    update("ssl.py", ssl_hashes[sys.version_info[:2]], [
        ("validate the server cert against it.",
         "validate the server cert against it and\n    check that it matches the hostname."),
        ("cert_reqs=cert_reqs,\n                                     cafile=ca_certs)",
         "cert_reqs=cert_reqs,\n                                     check_hostname=ca_certs is not None,"
         "\n                                     cafile=ca_certs)"),
    ])

    if sys.version_info[:2] == (3, 14):
        # CVE-2025-15367. CPython b234a2b67539f787e191d2ef19a7cbdce32874e7.
        update("poplib.py", "a6ffff188814b56d95b043c31d9e0dfee51ac6d6e92afe74ab070cb6136b076f", [
            ("        line = bytes(line, self.encoding)\n        self._putline(line)",
             "        line = bytes(line, self.encoding)\n"
             "        if re.search(b'[\\x00-\\x1F\\x7F]', line):\n"
             "            raise ValueError('Control characters not allowed in commands')\n"
             "        self._putline(line)"),
        ])
