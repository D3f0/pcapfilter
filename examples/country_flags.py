# -*- coding: utf-8 -*-

"""Print the country flags of the endpoints of every captured IP packet.

Usage, between a capture tool and (optionally) a viewer::

    tcpdump -i eth0 -s0 -w - | pcapfilter -m examples/country_flags.py > capture.pcapng

The flags are written to the standard error, because the standard output is
where the filtered packets are written: keeping them apart means the output is
still a valid capture that wireshark or tshark can read.  The lines look like::

    🇪🇸 192.168.1.10  ->  🇺🇸 8.8.8.8

Addresses that have no country (private ranges, unresolved ones) are shown
with a white flag instead.

The lookup is done by :mod:`pcapfilter.geoip`, which caches every answer.  By
default it calls the free ipwho.is service over HTTPS; export
``PCAPFILTER_GEOIP2_DB=/path/to/GeoLite2-Country.mmdb`` (and ``pip install
geoip2``) to resolve completely offline instead, or
``PCAPFILTER_GEOIP_BACKEND=ip-api`` to batch the requests (plain HTTP).

Read a stored capture, without keeping the filtered packets::

    pcapfilter -m examples/country_flags.py < capture.pcapng > /dev/null

Add ``-o`` when the stored capture uses the old pcap format instead of pcapng.

"""

import logging
import sys

from scapy.all import IP

from pcapfilter.geoip import CountryResolver, flag_emoji

LOG = logging.getLogger(__name__)

RESOLVER = CountryResolver()


def describe(address):
    """Return the flag emoji and the address, as a printable string."""
    return "{} {}".format(flag_emoji(RESOLVER.resolve(address)), address)


def packet_filter(packet):
    if IP in packet:
        line = "{}  ->  {}".format(describe(packet[IP].src), describe(packet[IP].dst))
        print(line, file=sys.stderr, flush=True)
    return packet
