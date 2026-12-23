"""Unit tests for the stdlib HTTPS download helper."""

from __future__ import annotations

import io
import urllib.error
from email.message import Message

import pytest

from obsidian_mitre_attack import fetch
from obsidian_mitre_attack.fetch import FetchError, fetch_text


class _Response(io.BytesIO):
    """Minimal stand-in for the object urlopen returns."""


@pytest.mark.unit
class TestFetchText:
    """Test fetch_text error handling and decoding."""

    def test_returns_decoded_body(self, mocker):
        """Test that the body is returned as UTF-8 text."""
        mocker.patch.object(
            fetch.urllib.request,
            "urlopen",
            return_value=_Response("T1059 ／ ok".encode()),  # noqa: RUF001
        )
        assert fetch_text("https://example.test/x.json") == "T1059 ／ ok"  # noqa: RUF001

    def test_http_error_raises_fetch_error(self, mocker):
        """Test that a 404 (e.g. a wrong ATT&CK version) gives a clear error."""
        error = urllib.error.HTTPError(
            "https://example.test/x.json", 404, "Not Found", Message(), None
        )
        mocker.patch.object(fetch.urllib.request, "urlopen", side_effect=error)
        with pytest.raises(FetchError, match="HTTP 404 Not Found"):
            fetch_text("https://example.test/x.json")

    def test_connection_error_raises_fetch_error(self, mocker):
        """Test that network failures are wrapped in FetchError."""
        mocker.patch.object(
            fetch.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("no route"),
        )
        with pytest.raises(FetchError, match="Could not download"):
            fetch_text("https://example.test/x.json")

    def test_rejects_non_https(self):
        """Test that only https URLs are downloaded."""
        with pytest.raises(FetchError, match="non-HTTPS"):
            fetch_text("http://example.test/x.json")
