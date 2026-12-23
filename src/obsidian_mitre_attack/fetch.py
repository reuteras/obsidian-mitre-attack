"""Download text over HTTPS using only the standard library."""

from __future__ import annotations

import urllib.error
import urllib.parse
import urllib.request

DEFAULT_TIMEOUT = 120


class FetchError(RuntimeError):
    """Raised when a URL cannot be downloaded."""


def fetch_text(url: str, timeout: float = DEFAULT_TIMEOUT) -> str:
    """Return the body of an HTTPS URL decoded as UTF-8.

    Args:
        url: The https:// URL to download.
        timeout: Socket timeout in seconds.

    Returns:
        The response body as text.

    Raises:
        FetchError: The URL is not https, the server returned an HTTP error,
            or the connection failed.
    """
    if urllib.parse.urlsplit(url).scheme != "https":
        raise FetchError(f"Refusing to download non-HTTPS URL: {url}")
    request = urllib.request.Request(
        url, headers={"User-Agent": "obsidian-mitre-attack"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            body: bytes = response.read()
    except urllib.error.HTTPError as error:
        raise FetchError(f"HTTP {error.code} {error.reason} for {url}") from error
    except (urllib.error.URLError, TimeoutError) as error:
        raise FetchError(f"Could not download {url}: {error}") from error
    return body.decode("utf-8")
