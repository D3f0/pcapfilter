# -*- coding: utf-8 -*-

"""Example pcapfilter module: print the country flag of every IP packet.

The country is looked up in an offline MaxMind DB (GeoIP2 or GeoLite2,
Country edition, ``.mmdb`` format). Nothing is sent over the network.

Setup::

    pip install maxminddb
    export GEOIP_COUNTRY_DB=/path/to/GeoLite2-Country.mmdb

Usage::

    tcpdump -i en0 -s0 -w - | pcapfilter -m examples/country_flags.py | wireshark -k -i -

Each packet that carries IPv4 or IPv6 addresses is passed through unchanged.
For every address a line like ``8.8.8.8 🇺🇸 -> 1.1.1.1 🇦🇺`` is written to
stderr, because stdout is reserved for the pcap stream. Addresses that are
not in the database (private ranges, for instance) are shown as ``??``.
"""

import os
import sys

FLAG_BASE = 0x1F1E6  # Regional Indicator Symbol Letter A
DATABASE_ENV_VAR = "GEOIP_COUNTRY_DB"

_READER = None


def country_code_to_flag(country_code):
    """Convert an ISO 3166-1 alpha-2 code such as ``"US"`` to its flag emoji."""
    if (
        not isinstance(country_code, str)
        or len(country_code) != 2
        or not country_code.isascii()
        or not country_code.isalpha()
    ):
        raise ValueError(
            "Expected a two-letter country code, got {!r}".format(country_code)
        )
    return "".join(
        chr(FLAG_BASE + ord(letter) - ord("A")) for letter in country_code.upper()
    )


def _ip_pairs(packet):
    """Yield the (source, destination) addresses of the IP layers in a packet."""
    for layer_name in ("IP", "IPv6"):
        if layer_name in packet:
            layer = packet[layer_name]
            yield str(layer.src), str(layer.dst)


def country_code_for_ip(reader, ip_address):
    """Return the ISO country code for an IP address, or ``None`` if unknown."""
    try:
        record = reader.get(ip_address)
    except ValueError:
        # Not a valid IP address for this database (e.g. IPv4 in an IPv6-only DB).
        return None
    if not record:
        return None
    for key in ("country", "registered_country"):
        country = record.get(key) or {}
        iso_code = country.get("iso_code")
        if iso_code:
            return iso_code
    return None


def describe_ip(reader, ip_address):
    """Return ``"<ip> <flag>"`` for a known address, or ``"<ip> ??"``."""
    country_code = country_code_for_ip(reader, ip_address)
    if not country_code:
        return "{} ??".format(ip_address)
    return "{} {}".format(ip_address, country_code_to_flag(country_code))


def _load_reader():
    """Open the MaxMind database configured through ``GEOIP_COUNTRY_DB``."""
    global _READER
    if _READER is not None:
        return _READER

    database_path = os.environ.get(DATABASE_ENV_VAR)
    if not database_path:
        raise RuntimeError(
            "Set {} to the path of a GeoIP2/GeoLite2 Country .mmdb database".format(
                DATABASE_ENV_VAR
            )
        )
    try:
        import maxminddb
    except ImportError as error:
        raise RuntimeError(
            "This example needs the maxminddb package: pip install maxminddb"
        ) from error

    _READER = maxminddb.open_database(database_path)
    return _READER


def packet_filter(packet, reader=None):
    """pcapfilter callback: print source/destination flags, return packet as is."""
    pairs = list(_ip_pairs(packet))
    if not pairs:
        return packet

    if reader is None:
        reader = _load_reader()

    for source, destination in pairs:
        line = "{} -> {}".format(
            describe_ip(reader, source), describe_ip(reader, destination)
        )
        # stdout carries the pcap stream; human-readable output goes to stderr.
        print(line, file=sys.stderr, flush=True)
    return packet
