"""NVD CVE API 2.0 client stub. No live HTTP unless explicitly enabled (VULNLAB_NVD_LIVE=1).

The API key is read from env NVD_API_KEY or the file NVD_API_KEY_FILE
(default ~/.config/cantata-vulnlab/nvd-api-key.txt), wrapped in Secret, sent
only as the 'apiKey' header, and never logged. Never commit the key.
"""
from __future__ import annotations

import json
import logging
import os
import stat
from pathlib import Path
from typing import Callable, Mapping
from urllib.parse import urlencode

from .config import ENV_NVD_KEY, NVD_HOST, Config
from .redact import Secret, install_log_redaction

log = logging.getLogger("cantata_vulnlab.nvd")
install_log_redaction()

NVD_BASE = f"https://{NVD_HOST}/rest/json/cves/2.0"
# transport(url, headers) -> (status, body_bytes)
Transport = Callable[[str, Mapping[str, str]], tuple]


class NvdError(Exception):
    pass


def load_nvd_key(config: Config, env: Mapping[str, str] | None = None) -> Secret | None:
    e = os.environ if env is None else env
    v = e.get(ENV_NVD_KEY, "").strip()
    if v:
        return Secret(v)
    p = Path(config.nvd_key_path)
    try:
        st = p.stat()
    except OSError:
        return None
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise NvdError("NVD key file must not be group/world accessible (chmod 600)")
    v = p.read_text().strip()
    return Secret(v) if v else None


def key_file_status(config: Config) -> str:
    """Safe check: 'ok' | 'missing' | 'empty' | 'insecure-mode'. Never returns content."""
    p = Path(config.nvd_key_path)
    try:
        st = p.stat()
    except OSError:
        return "missing"
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        return "insecure-mode"
    return "ok" if st.st_size > 0 and p.read_text().strip() else "empty"


def _no_live_transport(url: str, headers: Mapping[str, str]):
    raise NvdError("live NVD access is not implemented/enabled in this build")


class NvdClient:
    def __init__(self, config: Config, transport: Transport | None = None, key: Secret | None = None):
        self._config = config
        self._key = key if key is not None else load_nvd_key(config)
        if transport is None:
            if not config.nvd_live:
                transport = _no_live_transport
            else:
                raise NvdError("live transport is not implemented in this build")
        self._transport = transport

    @staticmethod
    def build_url(*, cpe_name: str | None = None, cve_id: str | None = None,
                  virtual_match: str | None = None, start_index: int = 0, results_per_page: int = 200) -> str:
        q: dict = {}
        if cve_id:
            q["cveId"] = cve_id
        if cpe_name:
            q["cpeName"] = cpe_name
        if virtual_match:
            q["virtualMatchString"] = virtual_match
        q["startIndex"] = start_index
        q["resultsPerPage"] = results_per_page
        return f"{NVD_BASE}?{urlencode(q)}"

    def query(self, **kwargs) -> dict:
        url = self.build_url(**kwargs)
        headers = {"Accept": "application/json", "User-Agent": "cantata-vulnlab/0.0.1"}
        if self._key:
            headers["apiKey"] = self._key.reveal()
        log.info("NVD query %s (key=%s)", url, "set" if self._key else "none")
        status, body = self._transport(url, headers)
        if status != 200:
            raise NvdError(f"NVD returned HTTP {status}")
        return json.loads(body)

    @staticmethod
    def cve_ids(result: Mapping) -> list[str]:
        return [v["cve"]["id"] for v in result.get("vulnerabilities", []) if "cve" in v]
