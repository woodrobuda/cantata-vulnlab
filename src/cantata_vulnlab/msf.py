"""msfrpcd client STUB: RPC call shapes only. No real transport, no network code.

Disabled unless VULNLAB_LAB_URL points at localhost. Every module execution
additionally needs a gate Grant matching the exact request. Metasploit is NOT installed here.
"""
from __future__ import annotations

import logging
from typing import Any, Callable, Mapping

from .config import Config
from .gate import Grant, require_grant
from .redact import Secret, install_log_redaction

log = logging.getLogger("cantata_vulnlab.msf")
install_log_redaction()

# transport(rpc_call: list) -> Any ; rpc_call = [method, *params] as in msfrpcd's msgpack API
Transport = Callable[[list], Any]


class MsfDisabled(Exception):
    pass


def _no_transport(call: list):
    raise MsfDisabled("no msfrpcd transport: waiting for Roy's disposable lab VM")


class MsfRpcClient:
    def __init__(self, config: Config, username: str | None = None, password: Secret | None = None,
                 transport: Transport | None = None):
        self._config = config
        self._user = username
        self._password = password
        self._transport = transport or _no_transport
        self._token: Secret | None = None

    def _ensure_enabled(self) -> None:
        if not self._config.lab_url_is_localhost():
            raise MsfDisabled("msfrpcd client disabled: VULNLAB_LAB_URL must point at localhost")

    # --- RPC shapes -------------------------------------------------------------
    @staticmethod
    def shape_login(user: str, password: Secret) -> list:
        return ["auth.login", user, password.reveal()]

    @staticmethod
    def shape_search(kind: str) -> list:
        if kind not in {"exploits", "auxiliary", "post", "payloads"}:
            raise ValueError("unknown module kind")
        return [f"module.{kind}"]

    @staticmethod
    def shape_execute(token: str, mtype: str, name: str, opts: Mapping[str, Any]) -> list:
        return ["module.execute", token, mtype, name, dict(opts)]

    @staticmethod
    def shape_sessions(token: str) -> list:
        return ["session.list", token]

    @staticmethod
    def module_type(name: str) -> str:
        return name.split("/", 1)[0]

    # --- operations -------------------------------------------------------------
    def login(self) -> None:
        self._ensure_enabled()
        if self._user is None or self._password is None:
            raise MsfDisabled("msfrpcd credentials not configured")
        res = self._transport(self.shape_login(self._user, self._password))
        tok = res.get("token") if isinstance(res, Mapping) else None
        if not tok:
            raise MsfDisabled("login failed")
        self._token = Secret(tok)
        log.info("msfrpcd login ok")

    def list_sessions(self) -> Any:
        self._ensure_enabled()
        if not self._token:
            raise MsfDisabled("not logged in")
        return self._transport(self.shape_sessions(self._token.reveal()))

    def execute(self, module: str, opts: Mapping[str, Any], *, grant: Grant | None = None) -> Any:
        """Run a module. Always needs a matching signed-gate grant."""
        self._ensure_enabled()
        mtype = self.module_type(module)
        rhosts = self._rhosts(opts)
        for h in rhosts:
            self._config.policy.check_host(h)
        if not rhosts:
            raise MsfDisabled("RHOSTS required")
        # Phase 0 is strict: EVERY execute needs a matching signed-gate grant (no scanner exemption).
        require_grant(grant, module, opts, rhosts)  # raises GateError (fail closed)
        if not self._token:
            raise MsfDisabled("not logged in")
        return self._transport(self.shape_execute(self._token.reveal(), mtype, module, opts))

    @staticmethod
    def _rhosts(opts: Mapping[str, Any]) -> list[str]:
        r = opts.get("RHOSTS") or opts.get("RHOST") or ""
        return [x for x in str(r).replace(",", " ").split() if x]
