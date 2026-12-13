//! Non-blocking reverse DNS with a shared cache.
//!
//! Callers ask [`DnsResolver::lookup`]; it answers from the cache immediately and,
//! on a miss, enqueues the address for a small worker pool with `try_send`.
//! A slow or dead DNS server therefore only delays names, never the caller.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, RwLock};
use std::thread;

use crossbeam_channel::{Receiver, Sender, TrySendError, bounded};

const QUEUE_CAPACITY: usize = 1024;
const MAX_CACHE_ENTRIES: usize = 8192;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsEntry {
    /// Name found via PTR record.
    Name(String),
    /// Lookup finished without a usable name.
    NoName,
}

/// Backend that performs one blocking reverse lookup. Swappable for tests.
pub type LookupFn = Arc<dyn Fn(IpAddr) -> Option<String> + Send + Sync>;

#[derive(Clone)]
pub struct DnsResolver {
    cache: Arc<RwLock<HashMap<IpAddr, DnsEntry>>>,
    pending: Arc<Mutex<HashSet<IpAddr>>>,
    tx: Sender<IpAddr>,
}

impl DnsResolver {
    /// Starts `workers` threads using the system resolver (`getnameinfo`).
    pub fn new(workers: usize) -> io::Result<Self> {
        Self::with_backend(workers, Arc::new(system_lookup))
    }

    pub fn with_backend(workers: usize, backend: LookupFn) -> io::Result<Self> {
        let (tx, rx) = bounded::<IpAddr>(QUEUE_CAPACITY);
        let resolver = Self {
            cache: Arc::new(RwLock::new(HashMap::new())),
            pending: Arc::new(Mutex::new(HashSet::new())),
            tx,
        };
        for i in 0..workers.max(1) {
            let rx: Receiver<IpAddr> = rx.clone();
            let cache = Arc::clone(&resolver.cache);
            let pending = Arc::clone(&resolver.pending);
            let backend = Arc::clone(&backend);
            thread::Builder::new()
                .name(format!("dns-{i}"))
                .spawn(move || {
                    // Ends when every Sender (i.e. every DnsResolver clone) is dropped.
                    for ip in rx.iter() {
                        let entry = match backend(ip) {
                            Some(name) => DnsEntry::Name(name),
                            None => DnsEntry::NoName,
                        };
                        if let Ok(mut c) = cache.write() {
                            if c.len() >= MAX_CACHE_ENTRIES {
                                c.clear();
                            }
                            c.insert(ip, entry);
                        }
                        if let Ok(mut p) = pending.lock() {
                            p.remove(&ip);
                        }
                    }
                })?;
        }
        Ok(resolver)
    }

    /// Returns the cached name, scheduling a lookup on a miss. Never blocks on I/O.
    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        if !is_resolvable(ip) {
            return None;
        }
        if let Ok(c) = self.cache.read()
            && let Some(entry) = c.get(&ip)
        {
            return match entry {
                DnsEntry::Name(n) => Some(n.clone()),
                DnsEntry::NoName => None,
            };
        }
        let newly_pending = self
            .pending
            .lock()
            .map(|mut p| p.insert(ip))
            .unwrap_or(false);
        if newly_pending {
            match self.tx.try_send(ip) {
                Ok(()) => {}
                Err(TrySendError::Full(ip) | TrySendError::Disconnected(ip)) => {
                    // Queue full: forget it; the next tick will ask again.
                    if let Ok(mut p) = self.pending.lock() {
                        p.remove(&ip);
                    }
                }
            }
        }
        None
    }

    /// Number of resolved-or-failed entries in the cache.
    pub fn cached(&self) -> usize {
        self.cache.read().map(|c| c.len()).unwrap_or(0)
    }

    /// Number of addresses currently queued or being resolved.
    pub fn pending(&self) -> usize {
        self.pending.lock().map(|p| p.len()).unwrap_or(0)
    }
}

/// Loopback, unspecified, multicast and link-local addresses never have useful PTRs.
pub fn is_resolvable(ip: IpAddr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_link_local() && !v4.is_broadcast(),
        IpAddr::V6(v6) => (v6.segments()[0] & 0xffc0) != 0xfe80,
    }
}

fn system_lookup(ip: IpAddr) -> Option<String> {
    match dns_lookup::lookup_addr(&ip) {
        // getnameinfo falls back to the numeric form when there is no PTR record.
        Ok(name) if name.parse::<IpAddr>().is_err() && !name.is_empty() => Some(name),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};
    use std::time::{Duration, Instant};

    fn wait_until(mut f: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if f() {
                return true;
            }
            thread::sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn miss_returns_immediately_then_hits_cache() {
        let backend: LookupFn = Arc::new(|ip| {
            thread::sleep(Duration::from_millis(50));
            Some(format!("host-{ip}"))
        });
        let r = DnsResolver::with_backend(2, backend).unwrap();
        let ip: IpAddr = Ipv4Addr::new(93, 184, 216, 34).into();

        let t = Instant::now();
        assert_eq!(r.lookup(ip), None);
        assert!(
            t.elapsed() < Duration::from_millis(40),
            "lookup must not block"
        );

        assert!(wait_until(|| r.lookup(ip).is_some()));
        assert_eq!(r.lookup(ip).as_deref(), Some("host-93.184.216.34"));
        assert_eq!(r.pending(), 0);
    }

    #[test]
    fn failures_are_cached_as_no_name() {
        let backend: LookupFn = Arc::new(|_| None);
        let r = DnsResolver::with_backend(1, backend).unwrap();
        let ip: IpAddr = Ipv4Addr::new(10, 1, 2, 3).into();
        r.lookup(ip);
        assert!(wait_until(|| r.cached() == 1));
        assert_eq!(r.lookup(ip), None);
    }

    #[test]
    fn duplicate_requests_are_coalesced() {
        let calls = Arc::new(Mutex::new(0));
        let c2 = Arc::clone(&calls);
        let backend: LookupFn = Arc::new(move |_| {
            *c2.lock().unwrap() += 1;
            thread::sleep(Duration::from_millis(30));
            Some("x".into())
        });
        let r = DnsResolver::with_backend(4, backend).unwrap();
        let ip: IpAddr = Ipv4Addr::new(1, 1, 1, 1).into();
        for _ in 0..50 {
            r.lookup(ip);
        }
        assert!(wait_until(|| r.cached() == 1));
        assert_eq!(*calls.lock().unwrap(), 1);
    }

    #[test]
    fn unresolvable_addresses_are_skipped() {
        assert!(!is_resolvable(Ipv4Addr::LOCALHOST.into()));
        assert!(!is_resolvable(Ipv4Addr::UNSPECIFIED.into()));
        assert!(!is_resolvable(Ipv4Addr::new(169, 254, 1, 1).into()));
        assert!(!is_resolvable(Ipv6Addr::LOCALHOST.into()));
        assert!(!is_resolvable(
            "fe80::1".parse::<Ipv6Addr>().unwrap().into()
        ));
        assert!(is_resolvable(Ipv4Addr::new(8, 8, 8, 8).into()));
        assert!(is_resolvable(
            "2606:4700::1111".parse::<Ipv6Addr>().unwrap().into()
        ));
    }
}
