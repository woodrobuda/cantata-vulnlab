import pytest

from cantata_vulnlab.config import Config
from cantata_vulnlab.gate import ExploitGate, GateError
from cantata_vulnlab.msf import MsfDisabled, MsfRpcClient
from cantata_vulnlab.redact import Secret

MOD = "exploit/unix/test/x"
OPTS = {"RHOSTS": "127.0.0.1", "LPORT": 4444}


class FakeTransport:
    def __init__(self):
        self.calls = []

    def __call__(self, call):
        self.calls.append(call)
        if call[0] == "auth.login":
            return {"result": "success", "token": "TEMPTOKEN123"}
        return {"job_id": 1}


def client(cfg, t):
    c = MsfRpcClient(cfg, "msf", Secret("pw-123456"), transport=t)
    c.login()
    return c


def test_default_stub_has_no_transport_and_is_disabled():
    with pytest.raises(MsfDisabled):
        MsfRpcClient(Config()).login()


def test_disabled_without_lab_url(cfg):
    from dataclasses import replace
    c = MsfRpcClient(replace(cfg, lab_url=None), "u", Secret("p"), transport=FakeTransport())
    with pytest.raises(MsfDisabled, match="localhost"):
        c.login()


def test_disabled_when_lab_url_not_localhost(cfg):
    from dataclasses import replace
    c = MsfRpcClient(replace(cfg, lab_url="http://10.0.0.5:55553"), "u", Secret("p"), transport=FakeTransport())
    with pytest.raises(MsfDisabled):
        c.login()


def test_execute_without_grant_refused_and_nothing_sent(cfg):
    t = FakeTransport()
    c = client(cfg, t)
    sent = len(t.calls)
    with pytest.raises(GateError):
        c.execute(MOD, OPTS)
    with pytest.raises(GateError):  # even scanner auxiliary needs a grant in phase 0
        c.execute("auxiliary/scanner/portscan/tcp", {"RHOSTS": "127.0.0.1"})
    assert len(t.calls) == sent


def test_execute_with_valid_grant_sends_expected_shape(cfg, mint):
    t = FakeTransport()
    c = client(cfg, t)
    grant = ExploitGate(cfg).authorize(mint(args=OPTS), module=MOD, args=OPTS, rhosts=["127.0.0.1"], scope_id="lab-1")
    assert c.execute(MOD, OPTS, grant=grant) == {"job_id": 1}
    assert t.calls[-1] == ["module.execute", "TEMPTOKEN123", "exploit", MOD, OPTS]


def test_grant_for_other_args_refused(cfg, mint):
    t = FakeTransport()
    c = client(cfg, t)
    grant = ExploitGate(cfg).authorize(mint(args=OPTS), module=MOD, args=OPTS, rhosts=["127.0.0.1"], scope_id="lab-1")
    with pytest.raises(GateError):
        c.execute(MOD, {**OPTS, "LPORT": 1}, grant=grant)


def test_non_localhost_rhosts_refused_before_gate(cfg):
    from cantata_vulnlab.netpolicy import PolicyError
    c = client(cfg, FakeTransport())
    with pytest.raises(PolicyError):
        c.execute(MOD, {"RHOSTS": "8.8.8.8"})


def test_rpc_shapes():
    assert MsfRpcClient.shape_search("exploits") == ["module.exploits"]
    assert MsfRpcClient.shape_sessions("t") == ["session.list", "t"]
    with pytest.raises(ValueError):
        MsfRpcClient.shape_search("../../x")
