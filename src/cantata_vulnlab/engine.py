"""Foundations on top of khoros-cantata-python (used as a library, never modified):

G1 typed record ports, G2 long-running cancellable glyphs with progress + bounded concurrency.
"""
from __future__ import annotations

import contextvars
import threading
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping

from khoros_cantata.kernel import (Connection, DataObject, Event, EventType, Node, NodeState, Port, Workspace, WorkspaceState)


class PortTypeError(TypeError):
    pass


class NodeTimeout(Exception):
    pass


class NodeCancelled(Exception):
    pass


@dataclass
class ProgressEvent:
    node_id: str
    fraction: float
    message: str = ""
    ts: float = field(default_factory=time.time)


@dataclass
class TypedPort(Port):
    vtype: Any = object
    fanout: list = field(default_factory=list)   # extra input ports (kernel allows one connection per output)

    def publish(self, data: DataObject):
        if not isinstance(data.value, self.vtype):
            raise PortTypeError(f"{self.id} expects {getattr(self.vtype, '__name__', self.vtype)}, "
                                f"got {type(data.value).__name__}")
        ws = self.node.workspace
        if ws is not None and getattr(ws.transport, "permanent", False):
            data.metadata["token"] = ws.transport.put(data)   # persist (evidence trail) before delivery
        super().publish(data)
        for inp in self.fanout:
            inp.data, inp.dav = data, True
            if ws is not None:
                ws.events.append(Event(EventType.DAV, self.node.id, self.id, inp.id))


class AsyncNode(Node):
    """Runs its executor in a worker thread with timeout, cooperative cancel and progress."""

    def __init__(self, id: str, timeout: float | None = None, **kw):
        super().__init__(id, **kw)
        self.timeout = timeout
        self.context["cancel"] = threading.Event()

    def progress(self, fraction: float, message: str = "") -> None:
        if self.workspace is not None and hasattr(self.workspace, "progress"):
            self.workspace.progress.append(ProgressEvent(self.id, max(0.0, min(1.0, fraction)), message))

    @property
    def cancelled(self) -> bool:
        return self.context["cancel"].is_set()

    def cancel(self) -> None:
        self.context["cancel"].set()

    def execute(self):
        self.context["cancel"].clear()
        self.state = NodeState.RUNNING
        ws = self.workspace
        if ws:
            ws.events.append(Event(EventType.START, self.id))
        result: dict[str, BaseException | None] = {"exc": None}
        cvctx = contextvars.copy_context()

        def work():
            try:
                if self.executor:
                    self.executor(self)
            except BaseException as exc:  # noqa: BLE001 - propagated to the caller below
                result["exc"] = exc

        t = threading.Thread(target=lambda: cvctx.run(work), daemon=True, name=f"glyph-{self.id}")
        t.start()
        t.join(self.timeout)
        exc = result["exc"]
        if t.is_alive():
            self.cancel()
            t.join(1.0)
            exc = NodeTimeout(f"{self.id} exceeded {self.timeout}s")
        elif exc is None and self.cancelled:
            exc = NodeCancelled(self.id)
        if exc is not None:
            self.error = exc
            self.modified = True
            self.state = NodeState.ERROR
            if ws:
                ws.events.append(Event(EventType.ERROR, self.id, payload=exc))
            raise exc
        self.modified = False
        self.state = NodeState.STOPPED
        if ws:
            ws.events.append(Event(EventType.COMPLETE, self.id))


class VulnWorkspace(Workspace):
    """Workspace with typed connections, bounded concurrent dispatch and cancellation."""

    def __init__(self, *a, max_concurrency: int = 2, **kw):
        super().__init__(*a, **kw)
        self.max_concurrency = max_concurrency
        self.progress: deque[ProgressEvent] = deque(maxlen=10_000)

    def connect(self, out: Port, inp: Port):
        ot, it = getattr(out, "vtype", None), getattr(inp, "vtype", None)
        if ot is None or it is None:
            raise PortTypeError("VulnWorkspace only accepts typed ports")
        if not (isinstance(ot, type) and isinstance(it, type) and issubclass(ot, it)):
            raise PortTypeError(f"cannot connect {out.id} ({ot.__name__}) to {inp.id} ({it.__name__})")
        if out.connection is not None:      # fan-out: one output feeding several inputs
            if inp.connection is not None:
                raise ValueError(f"input already connected: {inp.id}")
            c = Connection(out, inp)
            c.token = self.transport.put(DataObject())
            inp.connection = c
            out.fanout.append(inp)
            return c
        return super().connect(out, inp)

    def dispatch(self):
        pool = ThreadPoolExecutor(max_workers=self.max_concurrency, thread_name_prefix="vulnws")
        inflight: dict[Future, Node] = {}
        try:
            while True:
                self.request_dispatch()
                while (self.frontier and len(inflight) < self.max_concurrency
                       and self.state is WorkspaceState.RUNNING and not self._stopped):
                    node = self.nodes[self.frontier.popleft()]
                    if node.state is not NodeState.SCHEDULED:
                        continue
                    inflight[pool.submit(contextvars.copy_context().run, node.execute)] = node
                if not inflight:
                    return
                done, _ = wait(list(inflight), return_when=FIRST_COMPLETED)
                for f in done:
                    inflight.pop(f)
                    exc = f.exception()
                    if exc is not None:
                        self.error, self.state = exc, WorkspaceState.ERROR
                        self.cancel_all()
                        for g in list(inflight):
                            g.exception()  # drain
                        return
        finally:
            pool.shutdown(wait=True)

    def cancel_all(self) -> None:
        self._stopped = True
        for n in self.nodes.values():
            if isinstance(n, AsyncNode):
                n.cancel()

    def stop(self):
        self.cancel_all()
        super().stop()


def make_glyph(ws: Workspace, id: str, inputs: Mapping[str, type], outputs: Mapping[str, type],
               fn: Callable[[AsyncNode, dict], Mapping[str, Any]], *, timeout: float | None = 120.0,
               meta: dict | None = None) -> AsyncNode:
    """Create a typed glyph. `fn(node, input_values) -> {output_name: value}`; outputs are type-checked on publish."""
    node = AsyncNode(id, timeout=timeout)

    def executor(n: AsyncNode):
        vals = {k: p.data.value for k, p in n.inputs.items() if p.dav and p.data is not None}
        res = fn(n, vals)
        for name, v in res.items():
            if name not in n.outputs:
                raise PortTypeError(f"{n.id} has no output {name!r}")
            n.outputs[name].publish(DataObject(v, temporary=False, modified=True))

    node.executor = executor
    for name, t in inputs.items():
        node.inputs[name] = TypedPort(f"{id}.{name}", node, "input", vtype=t)
    for name, t in outputs.items():
        node.outputs[name] = TypedPort(f"{id}.{name}", node, "output", vtype=t)
    node.context.update(meta or {})
    ws.add(node)
    return node
