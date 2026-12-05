"""Deny-all network policy. Default allows only loopback; extras must be private lab ranges."""
from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Iterable

LOOPBACK_NAMES = frozenset({"localhost"})
DEFAULT_ALLOW = ("127.0.0.0/8", "::1/128")


class PolicyError(Exception):
    pass


def _all_private(net: ipaddress._BaseNetwork) -> bool:
    private_blocks = (
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
        "fc00::/7", "::1/128",
    )
    return any(net.version == ipaddress.ip_network(b).version and net.subnet_of(ipaddress.ip_network(b))
               for b in private_blocks)


@dataclass(frozen=True)
class NetworkPolicy:
    networks: tuple = field(default_factory=lambda: tuple(ipaddress.ip_network(n) for n in DEFAULT_ALLOW))

    @classmethod
    def from_entries(cls, extra: Iterable[str] = ()) -> "NetworkPolicy":
        nets = [ipaddress.ip_network(n) for n in DEFAULT_ALLOW]
        for e in extra:
            try:
                net = ipaddress.ip_network(e.strip(), strict=False)
            except ValueError as exc:
                raise PolicyError(f"invalid allowlist entry (hostnames are not accepted): {e!r}") from exc
            if not _all_private(net):
                raise PolicyError(f"allowlist entry {e!r} covers non-lab (public) address space")
            nets.append(net)
        return cls(tuple(nets))

    def check_host(self, host: str) -> None:
        """Raise PolicyError unless host is an allowed literal. No DNS is ever performed."""
        h = host.strip().strip("[]")
        if h.lower() in LOOPBACK_NAMES:
            return
        try:
            addr = ipaddress.ip_address(h)
        except ValueError:
            raise PolicyError(f"hostname {host!r} refused (only 'localhost' or literal allowlisted IPs; no DNS)")
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        if not any(addr.version == n.version and addr in n for n in self.networks):
            raise PolicyError(f"address {host!r} is not in the network allowlist")

    def allows(self, host: str) -> bool:
        try:
            self.check_host(host)
            return True
        except PolicyError:
            return False
