import pytest
from sitesentry.scanner import normalize_url


def test_normalize_adds_https():
    assert normalize_url("example.com") == "https://example.com"


def test_normalize_keeps_https():
    assert normalize_url("https://example.com/path") == "https://example.com/path"


@pytest.mark.parametrize("value", ["", "ftp://example.com", "https://", "https://user:pass@example.com"])
def test_rejects_invalid_urls(value):
    with pytest.raises(ValueError):
        normalize_url(value)
