from pathlib import Path

import pytest

from cantata_vulnlab.recon.parsers import (ParseError, parse_mtr_json, parse_nmap_xml, parse_pdml, parse_ping,
                                           parse_traceroute)

FX = Path(__file__).parent / "fixtures"


def fx(n):
    return (FX / n).read_text()


def test_ping_parse():
    r = parse_ping(fx("ping_ok.txt"))
    assert r["alive"] and r["received"] == 2 and r["rtt_avg_ms"] == pytest.approx(0.043)
    d = parse_ping(fx("ping_down.txt"))
    assert not d["alive"] and d["loss_pct"] == 100.0 and d["rtt_avg_ms"] is None
    with pytest.raises(ParseError):
        parse_ping("garbage")


def test_traceroute_parse():
    hops = parse_traceroute(fx("traceroute.txt"))
    assert [(h.ttl, h.ip) for h in hops] == [(1, "127.0.0.1"), (2, None), (3, "10.9.0.1")]
    assert hops[0].rtt_ms == pytest.approx(0.0293, abs=1e-3) and hops[1].rtt_ms is None


def test_mtr_parse():
    hops = parse_mtr_json(fx("mtr.json"))
    assert [(h.ttl, h.ip) for h in hops] == [(1, "127.0.0.1"), (2, None)]
    with pytest.raises(ParseError):
        parse_mtr_json("{}")


def test_nmap_services_parse():
    hs = parse_nmap_xml(fx("nmap_services.xml"))
    h = hs.hosts[0]
    assert h.addrs == ["127.0.0.1"] and h.hostnames == ["localhost"] and h.sources == ["nmap"]
    by = {p.number: p for p in h.ports}
    assert by[80].service.product == "Apache httpd" and by[80].service.cpe == ["cpe:/a:apache:http_server:2.4.49"]
    assert by[23].state == "closed" and by[8080].service.version == ""
    assert h.os_guess[0].accuracy == 95 and h.os_guess[0].cpe == ["cpe:/o:linux:linux_kernel:5"]
    assert len(hs.hosts) == 2  # parser is faithful; scope filtering is the glyph's job


def test_nmap_xxe_and_malformed_refused():
    with pytest.raises(ParseError, match="unsafe"):
        parse_nmap_xml(fx("nmap_xxe.xml"))
    with pytest.raises(ParseError):
        parse_nmap_xml("<nmaprun><host>")
    with pytest.raises(ParseError):
        parse_nmap_xml("<other/>")


def test_billion_laughs_refused():
    bomb = '<?xml version="1.0"?><!DOCTYPE l [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;&a;&a;">]><nmaprun>&b;</nmaprun>'
    with pytest.raises(ParseError):
        parse_nmap_xml(bomb)


def test_pdml_summary_and_scope_filter():
    s, hs = parse_pdml(fx("capture.pdml"), in_scope=lambda ip: ip.startswith("127."))
    assert s.packets == 3 and s.protocols["http"] == 2 and s.hosts == ["127.0.0.1"]
    assert s.out_of_scope_hosts_dropped == 1
    assert [(f.proto, f.dport, f.packets) for f in s.flows] == [("http", 80, 2)]
    assert [h.addrs for h in hs.hosts] == [["127.0.0.1"]] and hs.hosts[0].sources == ["capture"]
    with pytest.raises(ParseError):
        parse_pdml("<x/>")
