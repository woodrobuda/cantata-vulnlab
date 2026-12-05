"""Pure parsers for recon tool output. All XML goes through defusedxml (no DTDs/entities: XXE-safe).

These functions never touch the network or run processes; they work on text.
"""
from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter
from typing import Callable, Iterable

from defusedxml import ElementTree as DET
from defusedxml.common import DefusedXmlException

from ..schema import CaptureSummary, Flow, Hop, Host, HostSet, OsGuess, PortRec, Service


class ParseError(Exception):
    pass


def _xml(text: str):
    try:
        return DET.fromstring(text, forbid_dtd=True)
    except DefusedXmlException as exc:
        raise ParseError(f"unsafe XML refused: {type(exc).__name__}") from None
    except Exception as exc:
        raise ParseError(f"malformed XML: {type(exc).__name__}") from None


# ---- ping ---------------------------------------------------------------------------------------------
_PING_STATS = re.compile(r"(\d+) packets transmitted, (\d+) (?:packets )?received.*?(\d+(?:\.\d+)?)% packet loss")
_PING_RTT = re.compile(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+) ms")


def parse_ping(text: str) -> dict:
    m = _PING_STATS.search(text)
    if not m:
        raise ParseError("no ping statistics line")
    sent, recv, loss = int(m.group(1)), int(m.group(2)), float(m.group(3))
    r = _PING_RTT.search(text)
    return {"sent": sent, "received": recv, "loss_pct": loss, "alive": recv > 0,
            "rtt_avg_ms": float(r.group(2)) if r else None}


# ---- traceroute / mtr ---------------------------------------------------------------------------------
_TR_LINE = re.compile(r"^\s*(\d+)\s+(.*)$")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b|\b[0-9a-fA-F:]{2,39}:[0-9a-fA-F:]*\b")
_RTT = re.compile(r"([\d.]+)\s*ms")


def _valid_ip(s: str) -> str | None:
    try:
        return str(ipaddress.ip_address(s))
    except ValueError:
        return None


def parse_traceroute(text: str) -> list[Hop]:
    hops = []
    for line in text.splitlines():
        m = _TR_LINE.match(line)
        if not m:
            continue
        ttl, rest = int(m.group(1)), m.group(2)
        ip = next((v for v in (_valid_ip(x) for x in _IP.findall(rest)) if v), None)
        rtts = [float(x) for x in _RTT.findall(rest)]
        hops.append(Hop(ttl=ttl, ip=ip, rtt_ms=(sum(rtts) / len(rtts)) if rtts else None))
    return hops


def parse_mtr_json(text: str) -> list[Hop]:
    try:
        d = json.loads(text)
        hubs = d["report"]["hubs"]
    except Exception:
        raise ParseError("not mtr --json output") from None
    out = []
    for h in hubs:
        host = h.get("host", "")
        out.append(Hop(ttl=int(h["count"]), ip=_valid_ip(host) if host != "???" else None, rtt_ms=h.get("Avg")))
    return out


# ---- nmap ---------------------------------------------------------------------------------------------
def parse_nmap_xml(text: str, source: str = "nmap") -> HostSet:
    root = _xml(text)
    if root.tag != "nmaprun":
        raise ParseError("not an nmap XML document")
    hosts = []
    for h in root.findall("host"):
        status = (h.find("status").get("state") if h.find("status") is not None else "unknown")
        addrs, mac = [], None
        for a in h.findall("address"):
            t = a.get("addrtype")
            if t in ("ipv4", "ipv6"):
                v = _valid_ip(a.get("addr", ""))
                if v:
                    addrs.append(v)
            elif t == "mac":
                mac = a.get("addr")
        if not addrs:
            continue
        names = [n.get("name") for n in h.findall("./hostnames/hostname") if n.get("name")]
        ports = []
        for p in h.findall("./ports/port"):
            st = p.find("state")
            try:
                num = int(p.get("portid"))
            except (TypeError, ValueError):
                continue
            proto = p.get("protocol", "tcp")
            if proto not in ("tcp", "udp", "sctp"):
                continue
            svc = None
            s = p.find("service")
            if s is not None:
                svc = Service(name=s.get("name", ""), product=s.get("product", ""), version=s.get("version", ""),
                              extrainfo=s.get("extrainfo", ""), tunnel=s.get("tunnel", ""),
                              cpe=[c.text.strip() for c in s.findall("cpe") if c.text])
            ports.append(PortRec(proto=proto, number=num, state=(st.get("state") if st is not None else "unknown"),
                                 reason=(st.get("reason", "") if st is not None else ""), service=svc))
        oses = [OsGuess(name=m.get("name", ""), accuracy=int(m.get("accuracy", "0") or 0),
                        cpe=[c.text.strip() for c in m.findall("./osclass/cpe") if c.text])
                for m in h.findall("./os/osmatch")]
        hosts.append(Host(addrs=addrs, hostnames=names, mac=mac, os_guess=oses, status=status, ports=ports,
                          sources=[source]))
    return HostSet(hosts=hosts)


# ---- PDML (tshark -T pdml) ----------------------------------------------------------------------------
def parse_pdml(text: str, in_scope: Callable[[str], bool] = lambda ip: True) -> tuple[CaptureSummary, HostSet]:
    root = _xml(text)
    if root.tag != "pdml":
        raise ParseError("not PDML")
    protos: Counter = Counter()
    seen: set[str] = set()
    flows: Counter = Counter()
    dropped: set[str] = set()
    n = 0
    for pkt in root.findall("packet"):
        n += 1
        names = [p.get("name") for p in pkt.findall("proto") if p.get("name") not in ("geninfo", "frame")]
        for nm in names:
            protos[nm] += 1
        src = dst = None
        dport = None
        for f in pkt.iter("field"):
            fn = f.get("name")
            if fn in ("ip.src", "ipv6.src"):
                src = f.get("show")
            elif fn in ("ip.dst", "ipv6.dst"):
                dst = f.get("show")
            elif fn in ("tcp.dstport", "udp.dstport"):
                try:
                    dport = int(f.get("show"))
                except (TypeError, ValueError):
                    pass
        for ip in (src, dst):
            v = _valid_ip(ip) if ip else None
            if v:
                (seen if in_scope(v) else dropped).add(v)
        if src and dst and _valid_ip(src) and _valid_ip(dst) and in_scope(src) and in_scope(dst):
            top = next((x for x in reversed(names) if x not in ("eth", "ip", "ipv6", "tcp", "udp", "sll")), None)
            top = top or ("tcp" if "tcp" in names else "udp" if "udp" in names else "ip")
            flows[(src, dst, top, dport)] += 1
    summary = CaptureSummary(packets=n, protocols=dict(protos), hosts=sorted(seen),
                             flows=[Flow(src=s, dst=d, proto=p, dport=dp, packets=c)
                                    for (s, d, p, dp), c in sorted(flows.items(), key=lambda kv: -kv[1])],
                             out_of_scope_hosts_dropped=len(dropped))
    return summary, HostSet(hosts=[Host(addrs=[ip], sources=["capture"]) for ip in sorted(seen)])
