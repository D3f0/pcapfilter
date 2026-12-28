# -*- coding: utf-8 -*-

import io
import json

from pcapfilter.geoip import (
    UNKNOWN_FLAG,
    CountryResolver,
    IpApiBackend,
    IpWhoIsBackend,
    default_backend,
    flag_emoji,
    is_public_address,
    normalize_country_code,
)


class FakeBackend:
    """Backend returning canned answers and recording every call."""

    def __init__(self, answers=None):
        self.answers = answers or {}
        self.calls = []

    def lookup_many(self, addresses):
        addresses = list(addresses)
        self.calls.append(addresses)
        return {address: self.answers.get(address) for address in addresses}


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_flag_emoji_for_a_valid_code():
    assert flag_emoji("ES") == "\U0001f1ea\U0001f1f8"
    assert flag_emoji("es") == "\U0001f1ea\U0001f1f8"
    assert flag_emoji(" es ") == "\U0001f1ea\U0001f1f8"


def test_flag_emoji_for_an_alias():
    assert flag_emoji("UK") == flag_emoji("GB")


def test_flag_emoji_for_an_unknown_code():
    for code in (None, "", "X", "1234", "?"):
        assert flag_emoji(code) == UNKNOWN_FLAG


def test_normalize_country_code():
    assert normalize_country_code(" fr ") == "FR"
    assert normalize_country_code("UK") == "GB"
    assert normalize_country_code("") is None
    assert normalize_country_code(None) is None
    assert normalize_country_code("FRA") is None


def test_is_public_address():
    assert is_public_address("8.8.8.8")
    assert not is_public_address("192.168.1.10")
    assert not is_public_address("127.0.0.1")
    assert not is_public_address("fe80::1")
    assert not is_public_address("not an address")


def test_private_addresses_are_never_sent_to_the_backend():
    backend = FakeBackend()
    resolver = CountryResolver(backend=backend)

    assert resolver.resolve("192.168.1.10") is None
    assert resolver.resolve("127.0.0.1") is None
    assert resolver.resolve("::1") is None
    assert backend.calls == []


def test_resolve_queries_the_backend_once_then_caches():
    backend = FakeBackend({"8.8.8.8": "US"})
    resolver = CountryResolver(backend=backend)

    assert resolver.resolve("8.8.8.8") == "US"
    assert resolver.resolve("8.8.8.8") == "US"
    assert backend.calls == [["8.8.8.8"]]


def test_resolve_many_deduplicates_and_batches():
    backend = FakeBackend({"8.8.8.8": "US", "1.1.1.1": "AU"})
    resolver = CountryResolver(backend=backend)

    answers = resolver.resolve_many(["8.8.8.8", "1.1.1.1", "8.8.8.8", "10.0.0.1"])

    assert answers == {"8.8.8.8": "US", "1.1.1.1": "AU", "10.0.0.1": None}
    assert backend.calls == [["8.8.8.8", "1.1.1.1"]]


def test_unknown_answers_are_cached_for_a_while_and_then_retried():
    backend = FakeBackend({"8.8.8.8": "US"})
    resolver = CountryResolver(backend=backend, failure_ttl=0)

    assert resolver.resolve("9.9.9.9") is None
    assert resolver.resolve("9.9.9.9") is None
    assert len(backend.calls) == 2

    backend.answers["9.9.9.9"] = "CH"
    assert resolver.resolve("9.9.9.9") == "CH"


def test_a_broken_backend_does_not_stop_the_capture():
    class BrokenBackend(FakeBackend):
        def lookup_many(self, addresses):
            raise RuntimeError("network down")

    resolver = CountryResolver(backend=BrokenBackend())

    assert resolver.resolve("8.8.8.8") is None


def test_the_cache_is_bounded():
    resolver = CountryResolver(backend=FakeBackend(), max_cache_size=2)

    resolver.resolve_many(["8.8.8.8", "1.1.1.1", "9.9.9.9"])

    assert len(resolver._cache) == 2


def test_flag_helper_returns_the_emoji_of_an_address():
    resolver = CountryResolver(backend=FakeBackend({"8.8.8.8": "US"}))

    assert resolver.flag("8.8.8.8") == "\U0001f1fa\U0001f1f8"
    assert resolver.flag("10.0.0.1") == UNKNOWN_FLAG


def test_ipapi_backend_sends_one_batch_request(monkeypatch):
    sent = []

    def fake_urlopen(request, timeout=None):
        sent.append((request.full_url, json.loads(request.data.decode("utf-8"))))
        body = [
            {"status": "success", "countryCode": "US"},
            {"status": "fail", "message": "private range"},
        ]
        return FakeResponse(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    answers = IpApiBackend().lookup_many(["8.8.8.8", "10.0.0.1"])

    assert answers == {"8.8.8.8": "US", "10.0.0.1": None}
    assert sent == [
        (
            "http://ip-api.com/batch?fields=status,countryCode",
            ["8.8.8.8", "10.0.0.1"],
        )
    ]


def test_ipapi_backend_splits_large_batches(monkeypatch):
    calls = []

    def fake_urlopen(request, timeout=None):
        addresses = json.loads(request.data.decode("utf-8"))
        calls.append(addresses)
        body = [{"status": "success", "countryCode": "FR"}] * len(addresses)
        return FakeResponse(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    answers = IpApiBackend().lookup_many(["1.1.1.{}".format(i) for i in range(1, 251)])

    assert [len(call) for call in calls] == [100, 100, 50]
    assert len(answers) == 250


def test_ipapi_backend_survives_a_network_error(monkeypatch):
    def fake_urlopen(request, timeout=None):
        raise OSError("network is unreachable")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    assert IpApiBackend().lookup_many(["8.8.8.8"]) == {}


def test_ipwhois_backend_parses_a_successful_answer(monkeypatch):
    urls = []

    def fake_urlopen(url, timeout=None):
        urls.append(url)
        body = {"ip": "8.8.8.8", "success": True, "country_code": "US"}
        return FakeResponse(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    assert IpWhoIsBackend().lookup("8.8.8.8") == "US"
    assert IpWhoIsBackend().lookup_many(["8.8.8.8"]) == {"8.8.8.8": "US"}
    assert urls == ["https://ipwho.is/8.8.8.8"] * 2


def test_ipwhois_backend_handles_a_rejected_answer(monkeypatch):
    def fake_urlopen(url, timeout=None):
        body = {"ip": "10.0.0.1", "success": False, "message": "reserved range"}
        return FakeResponse(json.dumps(body).encode("utf-8"))

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    assert IpWhoIsBackend().lookup("10.0.0.1") is None


def test_ipwhois_backend_survives_a_network_error(monkeypatch):
    def fake_urlopen(url, timeout=None):
        raise OSError("network is unreachable")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    assert IpWhoIsBackend().lookup_many(["8.8.8.8"]) == {"8.8.8.8": None}


def test_default_backend_selects_the_online_service(monkeypatch):
    monkeypatch.delenv("PCAPFILTER_GEOIP2_DB", raising=False)
    monkeypatch.delenv("PCAPFILTER_GEOIP_BACKEND", raising=False)
    assert isinstance(default_backend(), IpWhoIsBackend)

    monkeypatch.setenv("PCAPFILTER_GEOIP_BACKEND", "ip-api")
    assert isinstance(default_backend(), IpApiBackend)
    assert isinstance(default_backend(backend_name="ipwhois"), IpWhoIsBackend)

    monkeypatch.setenv("PCAPFILTER_GEOIP_BACKEND", "nonsense")
    assert isinstance(default_backend(), IpWhoIsBackend)
