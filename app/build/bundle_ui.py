"""Prepare self-contained UI assets from the source HTML's pinned SHA-384 digests."""

import base64
import concurrent.futures
import hashlib
from pathlib import Path
import re
import sys
import time
from urllib.parse import urlsplit
from urllib.request import urlopen


SCRIPTS = re.compile(r'<script src="(https://[^"]+)"[^>]*>')
TRUSTED = {"unpkg.com", "cdn.jsdelivr.net", "cdn.tailwindcss.com"}


def checked_asset(tag, url, cache):
    integrity = re.search(r'integrity="sha384-([^"]+)"', tag)
    if not integrity or urlsplit(url).hostname not in TRUSTED:
        raise ValueError(f"Unexpected script or missing integrity hash: {url}")
    expected = base64.b64decode(integrity[1], validate=True)
    cached = cache / (hashlib.sha256(url.encode()).hexdigest() + ".js")
    if cached.exists():
        content = cached.read_bytes()
    else:
        for attempt in range(3):
            try:
                with urlopen(url, timeout=45) as response:
                    if urlsplit(response.url).hostname not in TRUSTED or urlsplit(response.url).scheme != "https":
                        raise ValueError("Unexpected asset redirect")
                    content = response.read(8 * 1024 * 1024)
                break
            except OSError:
                if attempt == 2:
                    raise
                time.sleep(1 + attempt)
    if hashlib.sha384(content).digest() != expected:
        raise ValueError(f"Integrity check failed for {url}")
    return expected.hex() + ".js", content


def bundle(directory, cache):
    index = directory / "index.html"
    html = index.read_text(encoding="utf-8")
    tags = list(SCRIPTS.finditer(html))
    if not tags:
        raise ValueError("No source scripts to bundle")
    target = directory / "vendor"
    target.mkdir(exist_ok=True)
    with concurrent.futures.ThreadPoolExecutor(5) as pool:
        results = [(m[1], pool.submit(checked_asset, m[0], m[1], cache)) for m in tags]
        for url, future in results:
            name, content = future.result()
            (target / name).write_bytes(content)
            html = html.replace(f'src="{url}"', f'src="/static/vendor/{name}"')
    html = re.sub(r'<link rel="preconnect" href="https://[^>]+>\s*', "", html)
    if re.search(r'<script\b[^>]*\bsrc=["\x27]https?://', html):
        raise ValueError("External UI script remains")
    index.write_text(html, encoding="utf-8")
    print(f"Bundled and verified {len(tags)} pinned browser scripts")


if __name__ == "__main__":
    bundle(Path(sys.argv[1]), Path(__file__).parent / "ui-cache")
