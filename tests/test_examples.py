# -*- coding: utf-8 -*-

"""Check that the example filter module works with the CLI pipeline."""

import importlib.util
import sys
from pathlib import Path

from scapy.all import Ether, IP, TCP

from pcapfilter.geoip import CountryResolver
from pcapfilter.pcapfilter import run_filter

from tests.test_geoip import FakeBackend
from tests.utils import PreloadedPcapFile, ReadablePcapWriter

EXAMPLE_PATH = Path(__file__).resolve().parent.parent / "examples" / "country_flags.py"


def load_example():
    spec = importlib.util.spec_from_file_location("country_flags", EXAMPLE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_example_prints_a_flag_per_ip_packet(monkeypatch, capsys):
    module = load_example()
    module.RESOLVER = CountryResolver(FakeBackend({"93.184.216.34": "ES"}))
    monkeypatch.setitem(sys.modules, "country_flags", module)

    input_file = PreloadedPcapFile(
        [Ether() / IP(src="93.184.216.34", dst="10.0.0.1") / TCP()]
    )
    output_file = ReadablePcapWriter()

    retval = run_filter(
        module="country_flags",
        _input=input_file.get_file(),
        _output=output_file.file_obj,
    )

    assert retval == 0
    captured = capsys.readouterr()
    assert "\U0001f1ea\U0001f1f8 93.184.216.34" in captured.err
    assert "\U0001f3f3 10.0.0.1" in captured.err
    # The packet still reaches the output capture, the flags do not pollute it.
    assert len(list(output_file.get_contents())) == 1


def test_example_ignores_packets_without_an_ip_layer(monkeypatch, capsys):
    module = load_example()
    module.RESOLVER = CountryResolver(FakeBackend())
    monkeypatch.setitem(sys.modules, "country_flags", module)

    input_file = PreloadedPcapFile([Ether()])
    output_file = ReadablePcapWriter()

    assert (
        run_filter(
            module="country_flags",
            _input=input_file.get_file(),
            _output=output_file.file_obj,
        )
        == 0
    )
    assert capsys.readouterr().err == ""
