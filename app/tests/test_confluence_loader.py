import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from confluence_loader import ConfluenceLoader, _normalize_urls, _split_csv


def test_normalize_cloud_url_without_wiki():
    web, api = _normalize_urls("https://example.atlassian.net")
    assert web == "https://example.atlassian.net/wiki"
    assert api == "https://example.atlassian.net/wiki/rest/api"


def test_normalize_cloud_url_with_wiki():
    web, api = _normalize_urls("https://example.atlassian.net/wiki")
    assert web == "https://example.atlassian.net/wiki"
    assert api == "https://example.atlassian.net/wiki/rest/api"


def test_normalize_server_url():
    web, api = _normalize_urls("https://confluence.example.com/confluence")
    assert web == "https://confluence.example.com/confluence"
    assert api == "https://confluence.example.com/confluence/rest/api"


def test_split_csv_trims_empty_values():
    assert _split_csv("SRE, OPS, ,platform") == ["SRE", "OPS", "platform"]


def test_config_status_is_non_secret():
    old_env = {
        key: os.environ.get(key)
        for key in (
            "CONFLUENCE_URL",
            "CONFLUENCE_USER",
            "CONFLUENCE_TOKEN",
            "CONFLUENCE_PAGE_IDS",
        )
    }
    try:
        os.environ["CONFLUENCE_URL"] = "https://example.atlassian.net/wiki"
        os.environ["CONFLUENCE_USER"] = "ops@example.com"
        os.environ["CONFLUENCE_TOKEN"] = "secret-token"
        os.environ["CONFLUENCE_PAGE_IDS"] = "123,456"
        loader = ConfluenceLoader()
        status = loader.config_status()
        assert status["configured"] is True
        assert status["token_configured"] is True
        assert status["page_ids"] == ["123", "456"]
        assert "secret-token" not in repr(status)
    finally:
        for key, value in old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


if __name__ == "__main__":
    tests = [
        test_normalize_cloud_url_without_wiki,
        test_normalize_cloud_url_with_wiki,
        test_normalize_server_url,
        test_split_csv_trims_empty_values,
        test_config_status_is_non_secret,
    ]
    for test in tests:
        test()
        print(f"PASS {test.__name__}")
