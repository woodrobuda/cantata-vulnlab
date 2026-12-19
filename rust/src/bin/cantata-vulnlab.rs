// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    std::process::exit(cantata_vulnlab::cli::main(&args));
}
