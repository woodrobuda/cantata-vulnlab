"""vulnlab CLI (offline helpers only): audit verify, lab-check, key-status. No scanning commands exist yet."""
from __future__ import annotations

import argparse
import sys

from .audit import AuditEntry, AuditError, verify_file
from .config import Config
from .lab import LabNotIsolated, assert_lab_isolated
from .nvd import key_file_status
from .use import AFFILIATION, AUTHORIZED_USE


def _print_notice() -> None:
    print(AUTHORIZED_USE, file=sys.stderr)
    print(AFFILIATION, file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    _print_notice()
    ap = argparse.ArgumentParser(
        prog="vulnlab",
        description="Lab-only vulnerability analysis helpers (authorized use only).",
        epilog=AUTHORIZED_USE,
    )
    sub = ap.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="audit log tools")
    asub = a.add_subparsers(dest="sub", required=True)
    v = asub.add_parser("verify", help="verify the hash chain")
    v.add_argument("path")
    v.add_argument("--anchor", help="seq:hash of a previously recorded head (detects truncation)")
    sub.add_parser("lab-check", help="refuse if this machine could reach outside (default route)")
    sub.add_parser("key-status", help="NVD key file status (never prints the key)")
    ns = ap.parse_args(argv)
    if ns.cmd == "audit":
        anchor = None
        if ns.anchor:
            seq, _, h = ns.anchor.partition(":")
            anchor = AuditEntry(int(seq), h)
        try:
            n = verify_file(ns.path, anchor)
        except (AuditError, OSError) as exc:
            print(f"AUDIT FAILED: {exc}", file=sys.stderr)
            return 2
        print(f"audit ok: {n} entries")
        return 0
    if ns.cmd == "lab-check":
        try:
            assert_lab_isolated()
        except LabNotIsolated as exc:
            print(f"REFUSED: {exc}", file=sys.stderr)
            return 3
        print("isolated: no default route")
        return 0
    if ns.cmd == "key-status":
        print(key_file_status(Config.from_env()))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
