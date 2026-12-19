// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Assemble the full guarded registry (all phase 0-3 glyphs).
use crate::cve::glyphs as cve_glyphs;
use crate::recon::glyphs as recon_glyphs;
use crate::registry::GuardedRegistry;
use crate::report_glyph;

pub fn build_registry() -> GuardedRegistry {
    let mut reg = GuardedRegistry::new();
    recon_glyphs::register(&mut reg).expect("recon glyphs");
    cve_glyphs::register(&mut reg).expect("cve glyphs");
    report_glyph::register(&mut reg).expect("report glyph");
    reg
}
