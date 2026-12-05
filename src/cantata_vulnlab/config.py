"""Configuration. Everything defaults to deny; nothing is enabled by merely importing."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from .netpolicy import NetworkPolicy, PolicyError

ENV_NVD_KEY = "NVD_API_KEY"
ENV_NVD_KEY_FILE = "NVD_API_KEY_FILE"
ENV_GATE_PUBKEY = "VULNLAB_GATE_PUBKEY"
ENV_LAB_URL = "VULNLAB_LAB_URL"
ENV_NVD_LIVE = "VULNLAB_NVD_LIVE"
ENV_ALLOWLIST = "VULNLAB_ALLOWLIST"  # comma separated private/loopback CIDRs
ENV_STATE_DIR = "VULNLAB_STATE_DIR"
NVD_HOST = "services.nvd.nist.gov"
DEFAULT_NVD_KEY_PATH = Path.home() / ".config" / "cantata-vulnlab" / "nvd-api-key.txt"


@dataclass(frozen=True)
class Config:
    policy: NetworkPolicy = field(default_factory=NetworkPolicy)
    gate_pubkey_path: Path | None = None
    lab_url: str | None = None
    nvd_live: bool = False
    nvd_key_path: Path = field(default_factory=lambda: DEFAULT_NVD_KEY_PATH)
    state_dir: Path = Path("state")

    @classmethod
    def from_env(cls, env: dict | None = None) -> "Config":
        e = os.environ if env is None else env
        extra = [x for x in e.get(ENV_ALLOWLIST, "").split(",") if x.strip()]
        try:
            policy = NetworkPolicy.from_entries(extra)
        except PolicyError:
            raise
        pk = e.get(ENV_GATE_PUBKEY)
        key_file = e.get(ENV_NVD_KEY_FILE)
        return cls(
            policy=policy,
            gate_pubkey_path=Path(pk) if pk else None,
            lab_url=e.get(ENV_LAB_URL) or None,
            nvd_live=e.get(ENV_NVD_LIVE) == "1",
            nvd_key_path=Path(key_file) if key_file else DEFAULT_NVD_KEY_PATH,
            state_dir=Path(e.get(ENV_STATE_DIR, "state")),
        )

    def lab_url_is_localhost(self) -> bool:
        """True only if lab_url is set and its host is a loopback literal/localhost."""
        if not self.lab_url:
            return False
        try:
            u = urlparse(self.lab_url)
            if u.scheme not in ("http", "https") or not u.hostname:
                return False
            host = u.hostname
        except ValueError:
            return False
        h = host.lower()
        if h == "localhost":
            return True
        import ipaddress
        try:
            return ipaddress.ip_address(h).is_loopback
        except ValueError:
            return False
