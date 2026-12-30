"""
confluence_loader.py — Confluence REST API client + SOP/runbook page loader + chunker.

Supports:
  - Confluence Cloud   (https://<domain>.atlassian.net/wiki)
  - Confluence Server  (https://<server>/confluence)

Configuration via environment variables:
  CONFLUENCE_URL          Base URL  (required)
  CONFLUENCE_USER         Email / username (required)
  CONFLUENCE_TOKEN        API token (Cloud) or password (Server)
  CONFLUENCE_SPACES       Comma-separated space keys to index  (default: none)
  CONFLUENCE_LABELS       Comma-separated CQL labels to filter (default: none)
  CONFLUENCE_PAGE_IDS     Comma-separated page IDs to index     (default: none)
  CONFLUENCE_CQL          Custom CQL query for page selection   (default: none)
  CONFLUENCE_MAX_PAGES    Max pages per sync run               (default: 500)
  CONFLUENCE_CHUNK_SIZE   Characters per chunk                 (default: 600)
  CONFLUENCE_CHUNK_OVERLAP Characters of overlap between chunks (default: 120)
"""

import logging
import os
import re
import time
from typing import Dict, Generator, List, Optional
from urllib.parse import parse_qs, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

log = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Configuration helpers
# ---------------------------------------------------------------------------


def _env(key: str, default: str = "") -> str:
    return os.environ.get(key, default).strip()


def _env_int(key: str, default: int) -> int:
    try:
        return int(os.environ.get(key, default))
    except (TypeError, ValueError):
        return default


def _split_csv(value: str) -> List[str]:
    return [item.strip() for item in value.split(",") if item.strip()]


def _normalize_urls(raw_url: str) -> tuple[str, str]:
    """Return (web base URL, REST API base URL) for Cloud or Server/DC."""
    base_url = raw_url.rstrip("/")
    if not base_url:
        return "", ""
    if base_url.endswith("/wiki"):
        return base_url, f"{base_url}/rest/api"
    if ".atlassian.net" in base_url:
        return f"{base_url}/wiki", f"{base_url}/wiki/rest/api"
    return base_url, f"{base_url}/rest/api"


# ---------------------------------------------------------------------------
# HTTP session with retry / back-off
# ---------------------------------------------------------------------------


def _make_session(user: str, token: str) -> requests.Session:
    s = requests.Session()
    s.auth = (user, token)
    s.headers.update({"Accept": "application/json", "Content-Type": "application/json"})
    retry = Retry(
        total=4,
        backoff_factor=1.0,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=["GET"],
    )
    adapter = HTTPAdapter(max_retries=retry)
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


# ---------------------------------------------------------------------------
# HTML → plain text extraction
# ---------------------------------------------------------------------------


def _html_to_text(html: str) -> str:
    """Strip HTML tags and Confluence macros; return clean plain text."""
    try:
        from bs4 import BeautifulSoup

        soup = BeautifulSoup(html, "html.parser")
        # Remove script / style / hidden panels
        for tag in soup(["script", "style", "ac:structured-macro"]):
            tag.decompose()
        text = soup.get_text(separator="\n")
    except ImportError:
        # Fallback: naive tag stripper
        text = re.sub(r"<[^>]+>", " ", html)
    # Collapse blank lines
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Text chunker
# ---------------------------------------------------------------------------


def _chunk_text(
    text: str,
    chunk_size: int = 600,
    overlap: int = 120,
) -> List[str]:
    """Split text into overlapping chunks on sentence/word boundaries."""
    if not text:
        return []

    # Prefer splitting on newline → sentence → word
    chunks: List[str] = []
    start = 0
    length = len(text)

    while start < length:
        end = min(start + chunk_size, length)
        # Try to extend to a sentence boundary (". ") within the last 25% of the window
        if end < length:
            boundary = text.rfind("\n", start + chunk_size // 2, end)
            if boundary == -1:
                boundary = text.rfind(". ", start + chunk_size // 2, end)
            if boundary == -1:
                boundary = text.rfind(" ", start + chunk_size // 2, end)
            if boundary != -1:
                end = boundary + 1

        chunk = text[start:end].strip()
        if chunk:
            chunks.append(chunk)
        start = end - overlap  # move back by overlap for continuity

    return chunks


# ---------------------------------------------------------------------------
# Confluence REST API client
# ---------------------------------------------------------------------------


class ConfluenceLoader:
    """
    Fetches Confluence pages and returns chunked document dicts suitable for
    indexing into the RAG vector store.

    Document dict schema:
      {
        "id":           "<space_key>_<page_id>_<chunk_idx>",
        "page_id":      "<page_id>",
        "title":        "<page title>",
        "url":          "<canonical page URL>",
        "space":        "<space key>",
        "labels":       ["label1", "label2"],
        "last_modified":"<ISO timestamp>",
        "chunk_index":  <int>,
        "text":         "<chunk content>",
      }
    """

    @classmethod
    def is_configured(cls) -> bool:
        """Returns True only when all required env vars are present."""
        return bool(_env("CONFLUENCE_URL") and _env("CONFLUENCE_USER") and _env("CONFLUENCE_TOKEN"))

    def __init__(self) -> None:
        self.raw_url = _env("CONFLUENCE_URL").rstrip("/")
        self.base_url, self.api_base = _normalize_urls(self.raw_url)
        self.user = _env("CONFLUENCE_USER")
        self.token = _env("CONFLUENCE_TOKEN")
        self._configured = bool(self.base_url and self.user and self.token)

        if not self._configured:
            log.debug(
                "ConfluenceLoader: CONFLUENCE_URL / CONFLUENCE_USER / CONFLUENCE_TOKEN "
                "are not set — Confluence integration disabled."
            )

        self.spaces: List[str] = _split_csv(_env("CONFLUENCE_SPACES"))
        self.labels: List[str] = _split_csv(_env("CONFLUENCE_LABELS"))
        self.page_ids: List[str] = _split_csv(_env("CONFLUENCE_PAGE_IDS"))
        self.cql = _env("CONFLUENCE_CQL")
        self.max_pages = _env_int("CONFLUENCE_MAX_PAGES", 500)
        self.chunk_size = _env_int("CONFLUENCE_CHUNK_SIZE", 600)
        self.chunk_overlap = _env_int("CONFLUENCE_CHUNK_OVERLAP", 120)

        self._session = _make_session(self.user, self.token)

    # ------------------------------------------------------------------
    # Internal API helpers
    # ------------------------------------------------------------------

    def _api(self, path: str, params: Optional[Dict] = None) -> Dict:
        """GET <base>/rest/api/<path> and return JSON."""
        url = f"{self.api_base}/{path.lstrip('/')}"
        resp = self._session.get(url, params=params, timeout=30)
        resp.raise_for_status()
        return resp.json()

    def _page_url(self, page_id: str) -> str:
        return f"{self.base_url}/pages/{page_id}"

    # ------------------------------------------------------------------
    # Page fetchers
    # ------------------------------------------------------------------

    def _fetch_pages_by_space(self, space_key: str) -> Generator[Dict, None, None]:
        """Yield raw page dicts from a single space (all pages)."""
        start = 0
        limit = 50
        fetched = 0

        while fetched < self.max_pages:
            try:
                data = self._api(
                    "content",
                    params={
                        "spaceKey": space_key,
                        "type": "page",
                        "status": "current",
                        "expand": "body.storage,version,metadata.labels,space",
                        "start": start,
                        "limit": limit,
                    },
                )
            except requests.HTTPError as exc:
                log.warning("Confluence API error for space %s: %s", space_key, exc)
                break

            results = data.get("results", [])
            if not results:
                break

            for page in results:
                fetched += 1
                yield page

            if data.get("_links", {}).get("next"):
                start += limit
            else:
                break

            time.sleep(0.1)  # be kind to Confluence rate limits

    def _fetch_pages_by_cql(self, cql: str) -> Generator[Dict, None, None]:
        """Yield raw page dicts that match a CQL query."""
        start = 0
        limit = 50
        fetched = 0
        cursor = ""

        while fetched < self.max_pages:
            try:
                params = {
                    "cql": cql,
                    "expand": "body.storage,version,metadata.labels,space",
                    "limit": limit,
                }
                if cursor:
                    params["cursor"] = cursor
                else:
                    params["start"] = start
                data = self._api("content/search", params=params)
            except requests.HTTPError as exc:
                log.warning("Confluence CQL error for query %s: %s", cql, exc)
                break

            results = data.get("results", [])
            if not results:
                break

            for result in results:
                fetched += 1
                page = result.get("content") if isinstance(result, dict) and "content" in result else result
                if page:
                    yield page

            next_link = data.get("_links", {}).get("next") or ""
            if next_link:
                cursor = parse_qs(urlparse(next_link).query).get("cursor", [""])[0]
                if not cursor:
                    start += limit
            else:
                break

            time.sleep(0.1)

    def _fetch_pages_by_label(self, label: str) -> Generator[Dict, None, None]:
        """Yield raw page dicts that have a specific label (CQL query)."""
        cql = f'type=page AND label="{label}" AND status=current'
        yield from self._fetch_pages_by_cql(cql)

    # ------------------------------------------------------------------
    # Document builder
    # ------------------------------------------------------------------

    def _page_to_docs(self, page: Dict) -> List[Dict]:
        """Convert a raw Confluence page dict into a list of chunk dicts."""
        page_id = page.get("id", "")
        title = page.get("title", "Untitled")
        space_key = page.get("space", {}).get("key", "")
        last_modified = page.get("version", {}).get("when", "")

        # Page canonical URL
        links = page.get("_links", {})
        web_ui = links.get("webui", "")
        url = f"{self.base_url}{web_ui}" if web_ui else self._page_url(page_id)

        # Labels
        labels = [lb.get("name", "") for lb in page.get("metadata", {}).get("labels", {}).get("results", [])]

        # Extract body
        body_html = page.get("body", {}).get("storage", {}).get("value", "")
        plain_text = _html_to_text(body_html)
        if not plain_text.strip():
            return []

        # Add title as first line for context
        full_text = f"{title}\n\n{plain_text}"

        chunks = _chunk_text(full_text, self.chunk_size, self.chunk_overlap)
        docs = []
        for idx, chunk in enumerate(chunks):
            docs.append(
                {
                    "id": f"{space_key}_{page_id}_{idx}",
                    "page_id": page_id,
                    "title": title,
                    "url": url,
                    "space": space_key,
                    "source_type": "confluence",
                    "labels": labels,
                    "last_modified": last_modified,
                    "chunk_index": idx,
                    "text": chunk,
                }
            )
        return docs

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    def load_all(self) -> List[Dict]:
        """
        Load all configured pages (by space and/or label) and return
        a flat list of chunk dicts ready for vector indexing.
        Returns an empty list silently when not configured.
        """
        if not self._configured:
            log.debug("ConfluenceLoader.load_all: skipped (not configured).")
            return []

        seen_ids: set = set()
        all_docs: List[Dict] = []

        if self.cql:
            log.info("Loading Confluence CQL: %s", self.cql)
            for page in self._fetch_pages_by_cql(self.cql):
                for doc in self._page_to_docs(page):
                    if doc["id"] not in seen_ids:
                        seen_ids.add(doc["id"])
                        all_docs.append(doc)

        if self.page_ids:
            for page_id in self.page_ids:
                log.info("Loading Confluence page: %s", page_id)
                for doc in self.load_page(page_id):
                    if doc["id"] not in seen_ids:
                        seen_ids.add(doc["id"])
                        all_docs.append(doc)

        if self.spaces:
            for space in self.spaces:
                log.info("Loading Confluence space: %s", space)
                for page in self._fetch_pages_by_space(space):
                    for doc in self._page_to_docs(page):
                        if doc["id"] not in seen_ids:
                            seen_ids.add(doc["id"])
                            all_docs.append(doc)

        if self.labels:
            for label in self.labels:
                log.info("Loading Confluence label: %s", label)
                for page in self._fetch_pages_by_label(label):
                    for doc in self._page_to_docs(page):
                        if doc["id"] not in seen_ids:
                            seen_ids.add(doc["id"])
                            all_docs.append(doc)

        if not self.cql and not self.page_ids and not self.spaces and not self.labels:
            log.warning(
                "No Confluence scope is configured. Set CONFLUENCE_PAGE_IDS, "
                "CONFLUENCE_CQL, CONFLUENCE_SPACES, or CONFLUENCE_LABELS."
            )

        log.info("Loaded %d chunks from Confluence.", len(all_docs))
        return all_docs

    def load_page(self, page_id: str) -> List[Dict]:
        """Load and chunk a single Confluence page by its numeric ID."""
        if not self._configured:
            return []
        try:
            page = self._api(
                f"content/{page_id}",
                params={"expand": "body.storage,version,metadata.labels,space"},
            )
            return self._page_to_docs(page)
        except requests.HTTPError as exc:
            log.error("Failed to load page %s: %s", page_id, exc)
            return []

    def test_connection(self) -> bool:
        """Returns True if credentials and URL are valid."""
        if not self._configured:
            return False
        try:
            self._api("space", params={"limit": 1})
            return True
        except Exception as exc:
            log.error("Confluence connection test failed: %s", exc)
            return False

    def config_status(self) -> Dict:
        """Return non-secret connector configuration for API/UI status."""
        return {
            "configured": self._configured,
            "url": self.base_url,
            "api_base": self.api_base,
            "user_configured": bool(self.user),
            "token_configured": bool(self.token),
            "spaces": self.spaces,
            "labels": self.labels,
            "page_ids": self.page_ids,
            "cql_configured": bool(self.cql),
            "max_pages": self.max_pages,
            "chunk_size": self.chunk_size,
            "chunk_overlap": self.chunk_overlap,
        }


def sync_confluence() -> List[Dict]:
    """Compatibility helper: load all configured Confluence docs."""
    return ConfluenceLoader().load_all()


def test_connection() -> bool:
    """Compatibility helper: test configured Confluence access."""
    return ConfluenceLoader().test_connection()
