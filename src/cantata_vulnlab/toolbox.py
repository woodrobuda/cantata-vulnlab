"""Assemble the full guarded registry (all phase 0-3 glyphs)."""
from __future__ import annotations

from .cve import glyphs as cve_glyphs
from .recon import glyphs as recon_glyphs
from . import report_glyph
from .registry import GuardedRegistry


def build_registry() -> GuardedRegistry:
    reg = GuardedRegistry()
    recon_glyphs.register(reg)
    cve_glyphs.register(reg)
    report_glyph.register(reg)
    return reg
