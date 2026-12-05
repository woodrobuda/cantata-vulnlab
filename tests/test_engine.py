import threading
import time

import pytest
from khoros_cantata.kernel import WorkspaceState

from cantata_vulnlab.engine import (AsyncNode, NodeTimeout, PortTypeError, TypedPort, VulnWorkspace, make_glyph)
from cantata_vulnlab.schema import FindingSet, Host, HostSet, TargetSet


def test_typed_connect_accepts_matching_and_rejects_mismatch():
    ws = VulnWorkspace()
    a = make_glyph(ws, "a", {}, {"o": HostSet}, lambda n, v: {"o": HostSet()})
    b = make_glyph(ws, "b", {"i": HostSet}, {}, lambda n, v: {})
    c = make_glyph(ws, "c", {"i": FindingSet}, {}, lambda n, v: {})
    ws.connect(a.outputs["o"], b.inputs["i"])
    with pytest.raises(PortTypeError):
        ws.connect(a.outputs["o"], c.inputs["i"])


def test_untyped_ports_rejected():
    from khoros_cantata.kernel import Node, Port
    ws = VulnWorkspace()
    n1, n2 = Node("x"), Node("y")
    p1, p2 = Port("x.o", n1, "output"), Port("y.i", n2, "input")
    with pytest.raises(PortTypeError):
        ws.connect(p1, p2)


def test_publish_type_checked():
    ws = VulnWorkspace()
    make_glyph(ws, "bad", {}, {"o": HostSet}, lambda n, v: {"o": FindingSet()})
    assert ws.run() is False and isinstance(ws.error, PortTypeError)


def test_pipeline_runs_and_values_flow():
    ws = VulnWorkspace()
    a = make_glyph(ws, "a", {}, {"o": TargetSet}, lambda n, v: {"o": TargetSet(targets=["127.0.0.1"], scope_id="s")})
    seen = {}

    def second(n, v):
        seen["t"] = v["i"].targets
        return {"o": HostSet(hosts=[Host(addrs=v["i"].targets)])}
    b = make_glyph(ws, "b", {"i": TargetSet}, {"o": HostSet}, second)
    ws.connect(a.outputs["o"], b.inputs["i"])
    assert ws.run() and seen["t"] == ["127.0.0.1"] and ws.state is WorkspaceState.COMPLETE


def test_timeout_cancels_long_glyph_cooperatively():
    ws = VulnWorkspace()
    stopped = threading.Event()

    def slow(n, v):
        while not n.cancelled:
            time.sleep(0.01)
        stopped.set()
        return {}
    make_glyph(ws, "slow", {}, {}, slow, timeout=0.2)
    assert ws.run() is False and isinstance(ws.error, NodeTimeout)
    assert stopped.wait(2)


def test_progress_events_recorded():
    ws = VulnWorkspace()

    def work(n, v):
        n.progress(0.5, "half")
        n.progress(2.0, "clamped")
        return {}
    make_glyph(ws, "w", {}, {}, work)
    ws.run()
    assert [(p.fraction, p.message) for p in ws.progress] == [(0.5, "half"), (1.0, "clamped")]


def test_bounded_concurrency_runs_in_parallel_but_capped():
    ws = VulnWorkspace(max_concurrency=2)
    lock, state = threading.Lock(), {"now": 0, "max": 0}

    def work(n, v):
        with lock:
            state["now"] += 1
            state["max"] = max(state["max"], state["now"])
        time.sleep(0.1)
        with lock:
            state["now"] -= 1
        return {}
    for i in range(5):
        make_glyph(ws, f"n{i}", {}, {}, work)
    assert ws.run()
    assert state["max"] == 2


def test_error_in_one_node_cancels_others_and_workspace_errors():
    ws = VulnWorkspace(max_concurrency=2)

    def long(n, v):
        while not n.cancelled:
            time.sleep(0.01)
        return {}
    make_glyph(ws, "long", {}, {}, long, timeout=5)
    make_glyph(ws, "boom", {}, {}, lambda n, v: (_ for _ in ()).throw(RuntimeError("boom")))
    t0 = time.time()
    assert ws.run() is False and time.time() - t0 < 3 and str(ws.error) in ("boom", "long")


def test_outputs_persisted_to_sqlite_transport(tmp_path):
    from cantata_vulnlab.store import SQLiteTransport
    tr = SQLiteTransport(tmp_path / "t.db")
    ws = VulnWorkspace(transport=tr)
    a = make_glyph(ws, "a", {}, {"o": HostSet}, lambda n, v: {"o": HostSet(hosts=[Host(addrs=["127.0.0.1"])])})
    ws.run()
    tok = a.outputs["o"].data.metadata["token"]
    back = tr.get(tok)
    assert isinstance(back.value, HostSet) and back.value.hosts[0].addrs == ["127.0.0.1"]


def test_fanout_one_output_to_two_inputs():
    ws = VulnWorkspace()
    a = make_glyph(ws, "a", {}, {"o": TargetSet}, lambda n, v: {"o": TargetSet(targets=["127.0.0.1"], scope_id="s")})
    got = []
    b = make_glyph(ws, "b", {"i": TargetSet}, {}, lambda n, v: got.append(("b", v["i"].targets)) or {})
    c = make_glyph(ws, "c", {"i": TargetSet}, {}, lambda n, v: got.append(("c", v["i"].targets)) or {})
    ws.connect(a.outputs["o"], b.inputs["i"])
    ws.connect(a.outputs["o"], c.inputs["i"])
    assert ws.run() and sorted(g[0] for g in got) == ["b", "c"]
