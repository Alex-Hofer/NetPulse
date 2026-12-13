//! Fuzzy search over app summaries.
//!
//! Query syntax (tokens are AND-ed, case-insensitive):
//! - `chrome`      fuzzy subsequence match against name, path, hosts, IPs
//! - `:443`        exact port match (local or remote)
//! - `tcp` / `udp` protocol filter
//! - `pid:1234`    process id filter

use crate::model::{AppSummary, Protocol};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Token {
    Fuzzy(String),
    Port(u16),
    Protocol(Protocol),
    Pid(u32),
}

/// A parsed search query. Empty query matches everything.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Query {
    pub tokens: Vec<Token>,
}

impl Query {
    pub fn parse(input: &str) -> Self {
        let tokens = input
            .split_whitespace()
            .map(|raw| {
                let t = raw.to_lowercase();
                if let Some(port) = t.strip_prefix(':').and_then(|p| p.parse::<u16>().ok()) {
                    Token::Port(port)
                } else if let Some(pid) = t.strip_prefix("pid:").and_then(|p| p.parse::<u32>().ok())
                {
                    Token::Pid(pid)
                } else if t == "tcp" {
                    Token::Protocol(Protocol::Tcp)
                } else if t == "udp" {
                    Token::Protocol(Protocol::Udp)
                } else {
                    Token::Fuzzy(t)
                }
            })
            .collect();
        Self { tokens }
    }

    pub fn is_empty(&self) -> bool {
        self.tokens.is_empty()
    }

    /// Returns a relevance score if the app matches every token, `None` otherwise.
    pub fn score(&self, app: &AppSummary) -> Option<i32> {
        let mut total = 0;
        for token in &self.tokens {
            match token {
                Token::Fuzzy(needle) => {
                    // Name matches rank above matches deep inside paths/hosts.
                    let name = app.name.to_lowercase();
                    let s = fuzzy_score(needle, &name)
                        .map(|s| s + 50)
                        .or_else(|| fuzzy_score(needle, &app.search_text))?;
                    total += s;
                }
                Token::Port(port) => {
                    let hit = app.connections.iter().any(|c| {
                        c.local.port() == *port || c.remote.is_some_and(|r| r.port() == *port)
                    });
                    if !hit {
                        return None;
                    }
                    total += 10;
                }
                Token::Protocol(proto) => {
                    if !app.connections.iter().any(|c| c.protocol == *proto) {
                        return None;
                    }
                }
                Token::Pid(pid) => {
                    if !app.pids.contains(pid) {
                        return None;
                    }
                    total += 10;
                }
            }
        }
        Some(total)
    }
}

/// Scores `needle` as a subsequence of `haystack` (both expected lower-case).
///
/// Bonuses: contiguous runs, matches at word boundaries, a match at position 0, and
/// substring hits. Returns `None` if `needle` is not a subsequence.
pub fn fuzzy_score(needle: &str, haystack: &str) -> Option<i32> {
    if needle.is_empty() {
        return Some(0);
    }
    if let Some(pos) = haystack.find(needle) {
        let boundary = pos == 0 || is_boundary(haystack.as_bytes()[pos - 1]);
        let bonus = if pos == 0 {
            40
        } else if boundary {
            30
        } else {
            20
        };
        return Some(100 + bonus + needle.len() as i32 * 4);
    }

    let hay = haystack.as_bytes();
    let mut score = 0i32;
    let mut hi = 0usize;
    let mut prev_match: Option<usize> = None;
    for &nc in needle.as_bytes() {
        let mut found = false;
        while hi < hay.len() {
            let hc = hay[hi];
            if hc == nc {
                score += 1;
                if prev_match.is_some_and(|p| p + 1 == hi) {
                    score += 5;
                }
                if hi == 0 || is_boundary(hay[hi - 1]) {
                    score += 3;
                }
                prev_match = Some(hi);
                hi += 1;
                found = true;
                break;
            }
            hi += 1;
        }
        if !found {
            return None;
        }
    }
    // Penalise matches that are spread over a long span.
    let span = prev_match.unwrap_or(0) as i32;
    Some(score - span / 16)
}

fn is_boundary(b: u8) -> bool {
    matches!(b, b' ' | b'\\' | b'/' | b'.' | b'-' | b'_' | b':' | b'|')
}

/// Builds the lower-cased haystack the collector stores in [`AppSummary::search_text`].
pub fn build_search_text<'a>(
    name: &str,
    path: Option<&str>,
    extra: impl Iterator<Item = &'a str>,
) -> String {
    let mut s = String::with_capacity(128);
    s.push_str(&name.to_lowercase());
    if let Some(p) = path {
        s.push('|');
        s.push_str(&p.to_lowercase());
    }
    for e in extra {
        s.push('|');
        s.push_str(&e.to_lowercase());
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Connection, SocketState};
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    fn app(name: &str, hosts: &[&str], port: u16, proto: Protocol, pid: u32) -> AppSummary {
        let conn = Connection {
            protocol: proto,
            local: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 50123),
            remote: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)), port)),
            remote_host: hosts.first().map(|h| h.to_string()),
            state: SocketState::Established,
            pid,
        };
        let path = format!("C:\\Program Files\\{name}\\{name}.exe");
        AppSummary {
            key: path.to_lowercase(),
            name: format!("{name}.exe"),
            search_text: build_search_text(name, Some(&path), hosts.iter().copied()),
            path: Some(path),
            pids: vec![pid],
            connections: vec![conn],
            tcp_count: 1,
            udp_count: 0,
            established: 1,
            listening: 0,
            up_bps: 0.0,
            down_bps: 0.0,
            total_up: 0,
            total_down: 0,
            history_up: vec![],
            history_down: vec![],
            remote_hosts: hosts.iter().map(|h| h.to_string()).collect(),
        }
    }

    #[test]
    fn parses_special_tokens() {
        let q = Query::parse("Chrome :443 TCP pid:77 udp");
        assert_eq!(
            q.tokens,
            vec![
                Token::Fuzzy("chrome".into()),
                Token::Port(443),
                Token::Protocol(Protocol::Tcp),
                Token::Pid(77),
                Token::Protocol(Protocol::Udp),
            ]
        );
        assert!(Query::parse("   ").is_empty());
    }

    #[test]
    fn fuzzy_subsequence() {
        assert!(fuzzy_score("chr", "chrome.exe").is_some());
        assert!(fuzzy_score("cme", "chrome.exe").is_some());
        assert!(fuzzy_score("xyz", "chrome.exe").is_none());
        assert_eq!(fuzzy_score("", "anything"), Some(0));
    }

    #[test]
    fn prefix_beats_scattered_match() {
        let prefix = fuzzy_score("code", "code.exe").unwrap();
        let scattered = fuzzy_score("code", "c_o_d_e_x.exe").unwrap();
        assert!(prefix > scattered);
    }

    #[test]
    fn query_matches_by_domain_port_protocol_pid() {
        let a = app("firefox", &["github.com"], 443, Protocol::Tcp, 10);
        assert!(Query::parse("github").score(&a).is_some());
        assert!(Query::parse(":443").score(&a).is_some());
        assert!(Query::parse(":80").score(&a).is_none());
        assert!(Query::parse("tcp").score(&a).is_some());
        assert!(Query::parse("udp").score(&a).is_none());
        assert!(Query::parse("pid:10").score(&a).is_some());
        assert!(Query::parse("pid:11").score(&a).is_none());
        assert!(Query::parse("fire :443 tcp").score(&a).is_some());
        assert!(Query::parse("fire spotify").score(&a).is_none());
    }

    #[test]
    fn name_hit_ranks_above_host_hit() {
        let by_name = app("discord", &["example.org"], 443, Protocol::Tcp, 1);
        let by_host = app("firefox", &["discord.com"], 443, Protocol::Tcp, 2);
        let q = Query::parse("discord");
        assert!(q.score(&by_name).unwrap() > q.score(&by_host).unwrap());
    }
}
