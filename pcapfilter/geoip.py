# -*- coding: utf-8 -*-

"""Resolve the country of an IP address and render it as a flag emoji.

This is the helper module used by ``examples/country_flags.py``, but it can be
imported from any filter module.

Three backends are shipped:

* :class:`IpWhoIsBackend` -- the default one.  Free, HTTPS, no API key, one
  address per request.
* :class:`IpApiBackend` -- free, no API key, up to 100 addresses per request,
  but the free endpoint is plain HTTP.
* :class:`MaxMindBackend` -- fully offline, requires the ``geoip2`` package and
  a local GeoLite2/GeoIP2 Country database.  Point the ``PCAPFILTER_GEOIP2_DB``
  environment variable at the ``.mmdb`` file to use it.

Set ``PCAPFILTER_GEOIP_BACKEND`` to ``ip-api`` to use the batch backend, or to
``ipwhois`` to force the default one.

Lookups are cached, so filtering a live capture does not hit the geolocation
service once per packet.  Private, loopback, link-local and multicast
addresses are never sent to a remote service.

"""

import ipaddress
import json
import logging
import os
import time
import urllib.error
import urllib.request
from collections import OrderedDict
from typing import Dict, Iterable, Iterator, List, Mapping, Optional

LOGGER = logging.getLogger(__name__)

#: Rendered when the country of an address could not be determined.
UNKNOWN_FLAG = "\U0001f3f3"  # white flag

_REGIONAL_INDICATOR_A = 0x1F1E6
_UPPERCASE_A = ord("A")

#: Codes reported by geolocation services that are not the ISO 3166-1 alpha-2
#: code the flag is built from.
_ALIASES = {"UK": "GB", "EL": "GR"}

#: Marker returned by the cache helpers when an address is not cached.
_MISSING = object()


def _chunked(items: List[str], size: int) -> Iterator[List[str]]:
    """Split *items* into lists of at most *size* elements."""
    for start in range(0, len(items), size):
        end = start + size
        yield items[start:end]


def normalize_country_code(country_code: Optional[str]) -> Optional[str]:
    """Return a validated two letter country code, or ``None``."""
    if not country_code:
        return None
    code = str(country_code).strip().upper()
    code = _ALIASES.get(code, code)
    if len(code) != 2 or not code.isalpha():
        return None
    return code


def flag_emoji(country_code: Optional[str]) -> str:
    """Return the unicode flag of *country_code*.

    ``"ES"`` becomes ``"🇪🇸"`` and anything that is not a valid country code
    becomes a white flag, so the caller never has to check for ``None``.
    """
    code = normalize_country_code(country_code)
    if code is None:
        return UNKNOWN_FLAG
    return "".join(
        chr(_REGIONAL_INDICATOR_A + ord(char) - _UPPERCASE_A) for char in code
    )


def is_public_address(address: str) -> bool:
    """Tell whether *address* is a global, routable IP address."""
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


class Backend:
    """Interface every geolocation backend implements."""

    def lookup_many(self, addresses: Iterable[str]) -> Mapping[str, Optional[str]]:
        """Return a mapping of address to country code (or ``None``)."""
        raise NotImplementedError

    def lookup(self, address: str) -> Optional[str]:
        return self.lookup_many([address]).get(address)


class IpWhoIsBackend(Backend):
    """Backend querying the free `ipwho.is <https://ipwho.is/>`_ service.

    HTTPS, no API key, one address per request, 10.000 requests per month on
    the free tier: the cache of :class:`CountryResolver` does most of the work
    when filtering a capture.
    """

    host = "https://ipwho.is"
    timeout = 5.0

    def lookup_many(self, addresses: Iterable[str]) -> Dict[str, Optional[str]]:
        return {address: self.lookup(address) for address in addresses}

    def lookup(self, address: str) -> Optional[str]:
        url = "{}/{}".format(self.host, address)
        try:
            with urllib.request.urlopen(url, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as error:
            LOGGER.warning("Could not resolve %s: %s", address, error)
            return None
        if not isinstance(body, dict) or not body.get("success"):
            return None
        return body.get("country_code")


class IpApiBackend(Backend):
    """Backend querying the free `ip-api.com <https://ip-api.com/>`_ service.

    The free endpoint is HTTP only, allows up to 100 addresses per batch and
    is rate limited to 45 requests per minute.
    """

    host = "http://ip-api.com"
    batch_size = 100
    timeout = 5.0

    def lookup_many(self, addresses: Iterable[str]) -> Dict[str, Optional[str]]:
        pending: List[str] = list(dict.fromkeys(addresses))
        results: Dict[str, Optional[str]] = {}
        for chunk in _chunked(pending, self.batch_size):
            results.update(self._query(chunk))
        return results

    def _query(self, chunk: List[str]) -> Dict[str, Optional[str]]:
        url = "{}/batch?fields=status,countryCode".format(self.host)
        payload = json.dumps(chunk).encode("utf-8")
        request = urllib.request.Request(
            url, data=payload, headers={"Content-Type": "application/json"}
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                body = json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as error:
            LOGGER.warning("Could not resolve %d address(es): %s", len(chunk), error)
            return {}
        if not isinstance(body, list) or len(body) != len(chunk):
            LOGGER.warning("Unexpected answer from %s", url)
            return {}
        answers: Dict[str, Optional[str]] = {}
        for address, item in zip(chunk, body):
            if isinstance(item, dict) and item.get("status") == "success":
                answers[address] = item.get("countryCode")
            else:
                answers[address] = None
        return answers


class MaxMindBackend(Backend):
    """Offline backend reading a GeoLite2/GeoIP2 Country database.

    Requires the ``geoip2`` package and the path of a ``.mmdb`` file.
    """

    def __init__(self, database_path: str):
        try:
            import geoip2.database
        except ImportError as error:  # pragma: no cover - depends on the env
            raise ImportError(
                "MaxMindBackend requires the geoip2 package: pip install geoip2"
            ) from error
        self._reader = geoip2.database.Reader(database_path)

    def lookup_many(self, addresses: Iterable[str]) -> Dict[str, Optional[str]]:
        answers: Dict[str, Optional[str]] = {}
        for address in addresses:
            try:
                answers[address] = self._reader.country(address).country.iso_code
            except Exception as error:  # geoip2 raises several error types
                LOGGER.debug("Could not resolve %s: %s", address, error)
                answers[address] = None
        return answers

    def close(self) -> None:
        self._reader.close()


class CountryResolver:
    """Resolve addresses to country codes, caching the answers.

    :param backend: geolocation backend, :func:`default_backend` by default.
    :param max_cache_size: number of addresses kept in the cache.
    :param ttl: seconds a successful answer stays cached.
    :param failure_ttl: seconds an unanswered address stays cached, so a
        temporary network problem does not blacklist an address forever.
    """

    def __init__(
        self,
        backend: Optional[Backend] = None,
        max_cache_size: int = 8192,
        ttl: float = 3600.0,
        failure_ttl: float = 300.0,
    ):
        self.backend = backend if backend is not None else default_backend()
        self.max_cache_size = max_cache_size
        self.ttl = ttl
        self.failure_ttl = failure_ttl
        self._cache: "OrderedDict[str, tuple]" = OrderedDict()

    def resolve(self, address: str) -> Optional[str]:
        """Return the country code of *address*, or ``None``."""
        return self.resolve_many([address]).get(address)

    def resolve_many(self, addresses: Iterable[str]) -> Dict[str, Optional[str]]:
        """Resolve several addresses at once, querying the backend only once."""
        resolved: Dict[str, Optional[str]] = {}
        pending: List[str] = []
        for address in dict.fromkeys(addresses):
            cached = self._cached(address)
            if cached is not _MISSING:
                resolved[address] = cached  # type: ignore[assignment]
            elif is_public_address(address):
                pending.append(address)
            else:
                resolved[address] = None

        if not pending:
            return resolved

        try:
            answers = self.backend.lookup_many(pending)
        except Exception as error:  # a broken backend must not stop the capture
            LOGGER.warning("Geolocation lookup failed: %s", error)
            answers = {}

        for address in pending:
            code = normalize_country_code(answers.get(address))
            resolved[address] = code
            self._store(address, code)
        return resolved

    def flag(self, address: str) -> str:
        """Return the flag emoji of *address*."""
        return flag_emoji(self.resolve(address))

    def clear_cache(self) -> None:
        self._cache.clear()

    def _cached(self, address: str):
        entry = self._cache.get(address)
        if entry is None:
            return _MISSING
        code, expires_at = entry
        if expires_at <= time.monotonic():
            del self._cache[address]
            return _MISSING
        self._cache.move_to_end(address)
        return code

    def _store(self, address: str, code: Optional[str]) -> None:
        ttl = self.ttl if code else self.failure_ttl
        self._cache[address] = (code, time.monotonic() + ttl)
        self._cache.move_to_end(address)
        while len(self._cache) > self.max_cache_size:
            self._cache.popitem(last=False)


def default_backend(
    database_path: Optional[str] = None, backend_name: Optional[str] = None
) -> Backend:
    """Return the MaxMind backend if configured, an online one otherwise.

    The local database wins over the network, and ``PCAPFILTER_GEOIP_BACKEND``
    (``ipwhois`` by default, or ``ip-api``) selects the online service.
    """
    database_path = database_path or os.environ.get("PCAPFILTER_GEOIP2_DB")
    if database_path:
        try:
            return MaxMindBackend(database_path)
        except ImportError as error:
            LOGGER.warning("%s; falling back to an online backend", error)

    name = (backend_name or os.environ.get("PCAPFILTER_GEOIP_BACKEND") or "").lower()
    if name in ("ip-api", "ip_api", "ipapi"):
        return IpApiBackend()
    if name not in ("", "ipwhois", "ip-who-is", "ipwho.is"):
        LOGGER.warning("Unknown geolocation backend %r, using ipwho.is", name)
    return IpWhoIsBackend()
