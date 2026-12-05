import json
import logging
import os
import stat

import pytest

from cantata_vulnlab import redact
from cantata_vulnlab.config import Config
from cantata_vulnlab.nvd import NvdClient, NvdError, key_file_status, load_nvd_key
from cantata_vulnlab.redact import Secret

FAKE_KEY = "11111111-2222-3333-4444-555555555555"  # fake test value only


class Mock:
    def __init__(self, status=200, body=None):
        self.calls, self.status = [], status
        self.body = json.dumps(body or {"vulnerabilities": [{"cve": {"id": "CVE-2024-0001"}}]}).encode()

    def __call__(self, url, headers):
        self.calls.append((url, dict(headers)))
        return self.status, self.body


def keyfile(tmp_path, content=FAKE_KEY, mode=0o600):
    p = tmp_path / "k.txt"
    p.write_text(content + "\n")
    p.chmod(mode)
    return p


def test_key_from_env_wins(tmp_path):
    cfg = Config(nvd_key_path=keyfile(tmp_path))
    assert load_nvd_key(cfg, {"NVD_API_KEY": "from-env-key"}).reveal() == "from-env-key"


def test_key_from_file_and_status(tmp_path):
    cfg = Config(nvd_key_path=keyfile(tmp_path))
    assert load_nvd_key(cfg, {}).reveal() == FAKE_KEY
    assert key_file_status(cfg) == "ok"


def test_key_missing_empty_insecure(tmp_path):
    assert load_nvd_key(Config(nvd_key_path=tmp_path / "none"), {}) is None
    assert key_file_status(Config(nvd_key_path=tmp_path / "none")) == "missing"
    cfg = Config(nvd_key_path=keyfile(tmp_path, content="", mode=0o600))
    assert key_file_status(cfg) == "empty" and load_nvd_key(cfg, {}) is None
    cfg = Config(nvd_key_path=keyfile(tmp_path, mode=0o644))
    assert key_file_status(cfg) == "insecure-mode"
    with pytest.raises(NvdError):
        load_nvd_key(cfg, {})


def test_query_uses_mocked_transport_only(tmp_path):
    m = Mock()
    c = NvdClient(Config(nvd_key_path=keyfile(tmp_path)), transport=m)
    res = c.query(cpe_name="cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*")
    assert NvdClient.cve_ids(res) == ["CVE-2024-0001"]
    url, headers = m.calls[0]
    assert url.startswith("https://services.nvd.nist.gov/rest/json/cves/2.0?") and "cpeName=" in url
    assert headers["apiKey"] == FAKE_KEY and "apiKey" not in url


def test_http_error_raises_without_key_in_message(tmp_path):
    c = NvdClient(Config(nvd_key_path=keyfile(tmp_path)), transport=Mock(status=403))
    with pytest.raises(NvdError) as e:
        c.query(cve_id="CVE-1")
    assert FAKE_KEY not in str(e.value)


def test_no_live_by_default_and_live_flag_not_implemented(tmp_path):
    c = NvdClient(Config(nvd_key_path=tmp_path / "none"))
    with pytest.raises(NvdError, match="not implemented"):
        c.query(cve_id="CVE-1")
    with pytest.raises(NvdError):
        NvdClient(Config(nvd_key_path=tmp_path / "none", nvd_live=True))


def test_secret_never_in_repr_str_format():
    s = Secret(FAKE_KEY)
    for out in (repr(s), str(s), f"{s}", "%s" % s, f"{s!r}", repr([s]), repr({"k": s})):
        assert FAKE_KEY not in out
    with pytest.raises(TypeError):
        import pickle
        pickle.dumps(s)


def test_no_secret_leak_in_logs(tmp_path, caplog):
    cfg = Config(nvd_key_path=keyfile(tmp_path))
    c = NvdClient(cfg, transport=Mock())
    with caplog.at_level(logging.DEBUG):
        c.query(cve_id="CVE-2024-0001")
        logging.getLogger("cantata_vulnlab.nvd").warning("oops %s apiKey=%s", FAKE_KEY, FAKE_KEY)
        logging.getLogger("cantata_vulnlab").error("password: hunter2 and %s", FAKE_KEY)
    assert FAKE_KEY not in caplog.text and "hunter2" not in caplog.text
    assert "NVD query" in caplog.text and "key=set" in caplog.text


def test_gate_and_msf_logs_do_not_leak(cfg, mint, caplog):
    from cantata_vulnlab.gate import ExploitGate, GateError
    with caplog.at_level(logging.DEBUG):
        with pytest.raises(GateError):
            ExploitGate(cfg).authorize(mint(), module="exploit/other", args={}, rhosts=["127.0.0.1"], scope_id="s")
    assert "signature" not in caplog.text.lower() or "bad signature" in caplog.text.lower()


def test_scrub_function():
    redact.register_secret("zzTopSecretValue")
    assert "zzTopSecretValue" not in redact.scrub("x zzTopSecretValue y")
    assert FAKE_KEY not in redact.scrub(f"id {FAKE_KEY}")


def test_repo_contains_no_nvd_key_material():
    """If an NVD key is configured locally, its value must not appear in the tree."""
    from pathlib import Path
    from cantata_vulnlab.config import DEFAULT_NVD_KEY_PATH, ENV_NVD_KEY, ENV_NVD_KEY_FILE
    candidates = []
    env_val = os.environ.get(ENV_NVD_KEY, "").strip()
    if env_val:
        candidates.append(env_val)
    for pth in (os.environ.get(ENV_NVD_KEY_FILE), str(DEFAULT_NVD_KEY_PATH)):
        if pth and Path(pth).is_file():
            v = Path(pth).read_text().strip()
            if v:
                candidates.append(v)
    if not candidates:
        pytest.skip("no NVD key configured to scan for")
    root = Path(__file__).resolve().parents[1]
    skip_parts = {".git", ".venv"}
    for val in candidates:
        for f in root.rglob("*"):
            if f.is_file() and skip_parts.isdisjoint(f.parts) and f.stat().st_size < 2_000_000:
                assert val.encode() not in f.read_bytes(), f"secret value found in {f.name}"
