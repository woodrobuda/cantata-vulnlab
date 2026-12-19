// Copyright 2026 Roy Woods
// Licensed under the Apache License, Version 2.0
//! Token buckets (per tool, per target, global) and a concurrency cap. Clock is injectable.
use crate::error::RateLimited;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

pub fn monotonic_clock() -> Clock {
    let start = Instant::now();
    Arc::new(move || start.elapsed().as_secs_f64())
}

pub struct TokenBucket {
    pub rate: f64,
    pub burst: f64,
    clock: Clock,
    tokens: f64,
    last: f64,
}

impl TokenBucket {
    pub fn new(rate_per_s: f64, burst: f64, clock: Clock) -> Result<Self, String> {
        if rate_per_s <= 0.0 || burst <= 0.0 {
            return Err("rate and burst must be positive".into());
        }
        let last = clock();
        Ok(Self {
            rate: rate_per_s,
            burst,
            clock,
            tokens: burst,
            last,
        })
    }

    fn refill(&mut self) {
        let now = (self.clock)();
        self.tokens = (self.burst).min(self.tokens + (now - self.last) * self.rate);
        self.last = now;
    }

    pub fn try_take(&mut self, n: f64) -> bool {
        self.refill();
        if self.tokens >= n {
            self.tokens -= n;
            true
        } else {
            false
        }
    }

    pub fn refund(&mut self, n: f64) {
        self.tokens = self.burst.min(self.tokens + n);
    }

    pub fn wait_time(&mut self, n: f64) -> f64 {
        self.refill();
        ((n - self.tokens) / self.rate).max(0.0)
    }
}

struct Inner {
    clock: Clock,
    global: TokenBucket,
    tool_args: (f64, f64),
    target_args: (f64, f64),
    tools: HashMap<String, TokenBucket>,
    targets: HashMap<String, TokenBucket>,
    concurrent: usize,
    max_concurrent: usize,
}

#[derive(Clone)]
pub struct Limiter {
    inner: Arc<Mutex<Inner>>,
}

impl Default for Limiter {
    fn default() -> Self {
        Self::new(5.0, 5.0, 2.0, 2.0, 1.0, 2.0, 2, monotonic_clock())
    }
}

impl Limiter {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        global_rate: f64,
        global_burst: f64,
        tool_rate: f64,
        tool_burst: f64,
        target_rate: f64,
        target_burst: f64,
        max_concurrent: usize,
        clock: Clock,
    ) -> Self {
        let global = TokenBucket::new(global_rate, global_burst, clock.clone()).expect("rates");
        Self {
            inner: Arc::new(Mutex::new(Inner {
                clock,
                global,
                tool_args: (tool_rate, tool_burst),
                target_args: (target_rate, target_burst),
                tools: HashMap::new(),
                targets: HashMap::new(),
                concurrent: 0,
                max_concurrent,
            })),
        }
    }

    fn bucket<'a>(
        map: &'a mut HashMap<String, TokenBucket>,
        key: &str,
        args: (f64, f64),
        clock: Clock,
    ) -> &'a mut TokenBucket {
        map.entry(key.to_string())
            .or_insert_with(|| TokenBucket::new(args.0, args.1, clock).expect("rates"))
    }

    /// Take tokens from the global, tool and each target bucket, plus a concurrency slot. All-or-nothing.
    pub fn acquire(&self, tool: &str, targets: &[String]) -> Result<(), RateLimited> {
        let mut g = self.inner.lock().unwrap();
        let clock = g.clock.clone();
        let tool_args = g.tool_args;
        let target_args = g.target_args;

        // Collect keys first so we can take sequentially with refund on failure.
        let mut taken_targets: Vec<String> = Vec::new();

        if !g.global.try_take(1.0) {
            return Err(RateLimited::new(format!("rate limit exceeded for {tool}")));
        }

        {
            let b = Self::bucket(&mut g.tools, tool, tool_args, clock.clone());
            if !b.try_take(1.0) {
                g.global.refund(1.0);
                return Err(RateLimited::new(format!("rate limit exceeded for {tool}")));
            }
        }

        for t in targets {
            let ok = {
                let b = Self::bucket(&mut g.targets, t, target_args, clock.clone());
                b.try_take(1.0)
            };
            if !ok {
                g.global.refund(1.0);
                if let Some(b) = g.tools.get_mut(tool) {
                    b.refund(1.0);
                }
                for prev in &taken_targets {
                    if let Some(b) = g.targets.get_mut(prev) {
                        b.refund(1.0);
                    }
                }
                return Err(RateLimited::new(format!("rate limit exceeded for {tool}")));
            }
            taken_targets.push(t.clone());
        }

        if g.concurrent >= g.max_concurrent {
            g.global.refund(1.0);
            if let Some(b) = g.tools.get_mut(tool) {
                b.refund(1.0);
            }
            for t in targets {
                if let Some(b) = g.targets.get_mut(t) {
                    b.refund(1.0);
                }
            }
            return Err(RateLimited::new("concurrency cap reached"));
        }
        g.concurrent += 1;
        Ok(())
    }

    pub fn release(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.concurrent > 0 {
            g.concurrent -= 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fake_clock(slot: Arc<AtomicU64>) -> Clock {
        Arc::new(move || f64::from_bits(slot.load(Ordering::SeqCst)))
    }

    #[test]
    fn token_bucket_refills_with_injected_clock() {
        let slot = Arc::new(AtomicU64::new(0.0f64.to_bits()));
        let mut b = TokenBucket::new(1.0, 2.0, fake_clock(slot.clone())).unwrap();
        assert!(b.try_take(1.0) && b.try_take(1.0) && !b.try_take(1.0));
        slot.store(1.0f64.to_bits(), Ordering::SeqCst);
        assert!(b.try_take(1.0) && !b.try_take(1.0));
        assert!((b.wait_time(1.0) - 1.0).abs() < 1e-9);
    }

    #[test]
    fn limiter_all_or_nothing_and_concurrency() {
        let slot = Arc::new(AtomicU64::new(0.0f64.to_bits()));
        let l = Limiter::new(1.0, 10.0, 1.0, 10.0, 1.0, 1.0, 1, fake_clock(slot.clone()));
        l.acquire("nmap", &["127.0.0.1".into()]).unwrap();
        let err = l.acquire("nmap", &["127.0.0.2".into()]).unwrap_err();
        assert!(err.0.contains("concurrency"));
        l.release();
        assert!(l.acquire("nmap", &["127.0.0.1".into()]).is_err());
        slot.store(5.0f64.to_bits(), Ordering::SeqCst);
        l.acquire("nmap", &["127.0.0.1".into()]).unwrap();
        l.release();
    }
}
