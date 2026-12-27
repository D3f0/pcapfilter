# -*- coding: utf-8 -*-

"""Offline tests for the examples/country_flags.py filter module."""

import importlib.util
from pathlib import Path

import pytest
from scapy.layers.inet import IP, TCP
from scapy.layers.inet6 import IPv6
from scapy.layers.l2 import ARP

EXAMPLE_PATH = Path(__file__).resolve().parent.parent / "examples" / "country_flags.py"


def load_example():
    spec = importlib.util.spec_from_file_location("country_flags_example", EXAMPLE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


country_flags = load_example()


class FakeReader:
    """Stands in for a maxminddb reader; no database or network is needed."""

    def __init__(self, records):
        self.records = records
        self.lookups = []

    def get(self, ip_address):
        self.lookups.append(ip_address)
        if ip_address == "192.0.2.99":
            raise ValueError("not a valid IP address")
        return self.records.get(ip_address)


@pytest.fixture
def reader():
    return FakeReader(
        {
            "8.8.8.8": {"country": {"iso_code": "US"}},
            "1.1.1.1": {"country": {"iso_code": "AU"}},
            "2001:4860:4860::8888": {"country": {"iso_code": "US"}},
            "2606:4700:4700::1111": {"country": {"iso_code": "AU"}},
            "203.0.113.10": {"registered_country": {"iso_code": "BR"}},
            "203.0.113.11": {"country": {}, "registered_country": {"iso_code": "DE"}},
            "203.0.113.12": {"country": {"iso_code": "GB"}},
            "203.0.113.13": {"registered_country": {"iso_code": "FR"}},
            "203.0.113.14": {},
            "10.0.0.1": None,
            "192.0.2.99": {"country": {"iso_code": "US"}},
        }
    )


@pytest.mark.parametrize(
    "code, expected",
    [
        ("US", "\U0001f1fa\U0001f1f8"),
        ("AU", "\U0001f1e6\U0001f1fa"),
        ("BR", "\U0001f1e7\U0001f1f7"),
        ("de", "\U0001f1e9\U0001f1ea"),
    ],
)
def test_country_code_to_flag(code, expected):
    assert country_flags.country_code_to_flag(code) == expected


@pytest.mark.parametrize("code", ["", "U", "USA", "U1", "🇺🇸", None, 42])
def test_country_code_to_flag_rejects_invalid_codes(code):
    with pytest.raises(ValueError):
        country_flags.country_code_to_flag(code)


@pytest.mark.parametrize(
    "ip_address, expected",
    [
        ("8.8.8.8", "US"),
        ("203.0.113.10", "BR"),  # country missing, registered_country used
        ("203.0.113.11", "DE"),  # empty country, registered_country used
        ("203.0.113.12", "GB"),  # country wins over registered_country
        ("203.0.113.14", None),  # record without country information
        ("10.0.0.1", None),  # private address not in the database
        ("198.51.100.1", None),  # address not in the database
        ("192.0.2.99", None),  # database rejects the address
    ],
)
def test_country_code_for_ip(reader, ip_address, expected):
    assert country_flags.country_code_for_ip(reader, ip_address) == expected


def test_describe_ip(reader):
    assert (
        country_flags.describe_ip(reader, "8.8.8.8") == "8.8.8.8 \U0001f1fa\U0001f1f8"
    )
    assert country_flags.describe_ip(reader, "10.0.0.1") == "10.0.0.1 ??"


def test_packet_filter_prints_flags_to_stderr_and_keeps_packet(reader, capsys):
    packet = IP(src="8.8.8.8", dst="1.1.1.1") / TCP(sport=12345, dport=443)

    result = country_flags.packet_filter(packet, reader=reader)

    assert result is packet
    captured = capsys.readouterr()
    assert captured.out == ""  # stdout is the pcap stream and must stay clean
    assert captured.err.strip() == (
        "8.8.8.8 \U0001f1fa\U0001f1f8 -> 1.1.1.1 \U0001f1e6\U0001f1fa"
    )
    assert reader.lookups == ["8.8.8.8", "1.1.1.1"]


def test_packet_filter_handles_ipv6(reader, capsys):
    packet = IPv6(src="2001:4860:4860::8888", dst="2606:4700:4700::1111")

    result = country_flags.packet_filter(packet, reader=reader)

    assert result is packet
    assert capsys.readouterr().err.strip() == (
        "2001:4860:4860::8888 \U0001f1fa\U0001f1f8 -> "
        "2606:4700:4700::1111 \U0001f1e6\U0001f1fa"
    )


def test_packet_filter_marks_unknown_addresses(reader, capsys):
    packet = IP(src="10.0.0.1", dst="203.0.113.10") / TCP()

    assert country_flags.packet_filter(packet, reader=reader) is packet
    assert capsys.readouterr().err.strip() == (
        "10.0.0.1 ?? -> 203.0.113.10 \U0001f1e7\U0001f1f7"
    )


def test_packet_filter_ignores_non_ip_packets(monkeypatch, capsys):
    monkeypatch.delenv(country_flags.DATABASE_ENV_VAR, raising=False)
    monkeypatch.setattr(country_flags, "_READER", None)
    packet = ARP()

    assert country_flags.packet_filter(packet) is packet
    captured = capsys.readouterr()
    assert captured.out == ""
    assert captured.err == ""


def test_load_reader_requires_database_path(monkeypatch):
    monkeypatch.delenv(country_flags.DATABASE_ENV_VAR, raising=False)
    monkeypatch.setattr(country_flags, "_READER", None)

    with pytest.raises(RuntimeError, match=country_flags.DATABASE_ENV_VAR):
        country_flags._load_reader()


def test_load_reader_requires_maxminddb(monkeypatch):
    monkeypatch.setattr(country_flags, "_READER", None)
    monkeypatch.setenv(country_flags.DATABASE_ENV_VAR, "does-not-need-to-exist.mmdb")
    monkeypatch.setitem(__import__("sys").modules, "maxminddb", None)

    with pytest.raises(RuntimeError, match="pip install maxminddb"):
        country_flags._load_reader()


def test_load_reader_opens_database_once(monkeypatch):
    opened = []

    class FakeMaxMindDb:
        @staticmethod
        def open_database(path):
            opened.append(path)
            return FakeReader({})

    monkeypatch.setattr(country_flags, "_READER", None)
    monkeypatch.setenv(country_flags.DATABASE_ENV_VAR, "country.mmdb")
    monkeypatch.setitem(__import__("sys").modules, "maxminddb", FakeMaxMindDb)

    first = country_flags._load_reader()
    second = country_flags._load_reader()

    assert first is second
    assert opened == ["country.mmdb"]
