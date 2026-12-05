"""NVD access for correlation: SQLite cache + rate limiter + pagination around NvdClient.

Never calls the network by itself: it only uses the NvdClient's transport (mocked in tests; live
transport is disabled until Roy approves). Cache keys never include the API key.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Callable

from ..nvd import NvdClient
from ..ratelimit import TokenBucket

NVD_WINDOW_S = 30.0
NVD_LIMIT_NO_KEY = 5      # per 30 s (NVD guidance; to be verified before live use)
NVD_LIMIT_WITH_KEY = 50


class NvdCache:
    def __init__(self, path: Path | str | None, ttl_s: float = 24 * 3600, clock: Callable[[], float] = time.time):
        self._ttl, self._clock = ttl_s, clock
        self._lock = threading.Lock()
        if path is None:
            self._con = sqlite3.connect(":memory:", check_same_thread=False)
        else:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
            self._con = sqlite3.connect(path, check_same_thread=False)
        self._con.execute("CREATE TABLE IF NOT EXISTS nvd_cache (k TEXT PRIMARY KEY, fetched REAL, body TEXT)")

    def get(self, k: str):
        with self._lock:
            row = self._con.execute("SELECT fetched, body FROM nvd_cache WHERE k=?", (k,)).fetchone()
        if row and self._clock() - row[0] <= self._ttl:
            return json.loads(row[1])
        return None

    def put(self, k: str, body: dict) -> None:
        with self._lock:
            self._con.execute("INSERT OR REPLACE INTO nvd_cache VALUES (?,?,?)", (k, self._clock(), json.dumps(body)))
            self._con.commit()


class NvdService:
    def __init__(self, client: NvdClient, cache: NvdCache | None = None, has_key: bool = False,
                 clock: Callable[[], float] = time.monotonic, sleep: Callable[[float], None] = time.sleep,
                 max_pages: int = 20, page_size: int = 200):
        self.client, self.cache = client, cache or NvdCache(None)
        n = NVD_LIMIT_WITH_KEY if has_key else NVD_LIMIT_NO_KEY
        self._bucket = TokenBucket(n / NVD_WINDOW_S, n, clock)
        self._sleep, self.max_pages, self.page_size = sleep, max_pages, page_size
        self.requests_made = 0

    def _take(self) -> None:
        while not self._bucket.try_take():
            self._sleep(self._bucket.wait_time())

    def cves_for_virtual_match(self, vms: str) -> list[dict]:
        """All CVE records for a virtualMatchString, paginated, cached (page-level)."""
        out, start = [], 0
        for _ in range(self.max_pages):
            url = self.client.build_url(virtual_match=vms, start_index=start, results_per_page=self.page_size)
            page = self.cache.get(url)
            if page is None:
                self._take()
                page = self.client.query(virtual_match=vms, start_index=start, results_per_page=self.page_size)
                self.requests_made += 1
                self.cache.put(url, page)
            vulns = page.get("vulnerabilities", [])
            out += [v["cve"] for v in vulns if "cve" in v]
            start += len(vulns)
            if not vulns or start >= int(page.get("totalResults", start)):
                break
        return out
