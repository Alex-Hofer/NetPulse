//! Black-box tests: run the real `netpulse.exe` and check exit codes, stdout and stderr.
//! None of them needs administrator rights or opens a window.

use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::process::{Command, Output};

use serde_json::Value;

type TestResult = Result<(), Box<dyn Error>>;
/// `(name, up_bps, down_bps)` per app.
type Rates = Vec<(String, String, String)>;

fn netpulse(args: &[&str]) -> Result<Output, Box<dyn Error>> {
    Ok(Command::new(env!("CARGO_BIN_EXE_netpulse"))
        .args(args)
        .output()?)
}

/// Runs a dump command and parses stdout as JSON.
fn netpulse_json(args: &[&str]) -> Result<Value, Box<dyn Error>> {
    let out = netpulse(args)?;
    assert!(
        out.status.success(),
        "{args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a Value, Box<dyn Error>> {
    value
        .get(key)
        .ok_or_else(|| format!("missing field '{key}'").into())
}

fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, Box<dyn Error>> {
    field(value, key)?
        .as_str()
        .ok_or_else(|| format!("field '{key}' is not a string").into())
}

fn in_documentation_range(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => matches!(
            v4.octets(),
            [203, 0, 113, _] | [198, 51, 100, _] | [192, 0, 2, _]
        ),
        IpAddr::V6(v6) => v6.segments()[..2] == [0x2001, 0x0db8],
    }
}

#[test]
fn help_exits_zero_and_prints_usage() -> TestResult {
    let out = netpulse(&["--help"])?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout)?;
    assert!(stdout.contains("USAGE:"), "{stdout}");
    assert!(stdout.contains("--dump-apps"), "{stdout}");
    Ok(())
}

#[test]
fn version_matches_cargo_pkg_version() -> TestResult {
    let out = netpulse(&["--version"])?;
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8(out.stdout)?;
    assert_eq!(
        stdout.trim(),
        format!("netpulse {}", env!("CARGO_PKG_VERSION"))
    );
    Ok(())
}

#[test]
fn unknown_option_exits_2() -> TestResult {
    let out = netpulse(&["--frobnicate"])?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("unknown option '--frobnicate'"), "{stderr}");
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn invalid_sample_exits_2() -> TestResult {
    let out = netpulse(&["--dump-apps", "--sample", "0"])?;
    assert_eq!(out.status.code(), Some(2));
    let stderr = String::from_utf8(out.stderr)?;
    assert!(stderr.contains("--sample"), "{stderr}");
    Ok(())
}

#[test]
fn demo_with_dump_connections_is_rejected() -> TestResult {
    let out = netpulse(&["--demo", "--dump-connections"])?;
    assert_eq!(out.status.code(), Some(2));
    assert!(out.stdout.is_empty());
    Ok(())
}

#[test]
fn dump_connections_is_valid_json() -> TestResult {
    let json = netpulse_json(&["--dump-connections", "--compact"])?;
    let items = field(&json, "items")?
        .as_array()
        .ok_or("items is not an array")?;
    let count = field(&json, "count")?
        .as_u64()
        .ok_or("count is not a number")?;
    assert_eq!(count as usize, items.len());
    assert!(!items.is_empty(), "a running Windows host has sockets");
    for item in items {
        assert!(field(item, "pid")?.is_u64(), "{item}");
        let protocol = text(item, "protocol")?;
        assert!(matches!(protocol, "tcp" | "udp"), "{protocol}");
        let local = text(item, "local")?;
        local
            .parse::<SocketAddr>()
            .map_err(|e| format!("local '{local}': {e}"))?;
    }
    Ok(())
}

#[test]
fn dump_apps_demo_is_deterministic() -> TestResult {
    let args = ["--dump-apps", "--demo", "--compact"];
    let (first, second) = (netpulse_json(&args)?, netpulse_json(&args)?);

    // Names and rates must be identical; only timings and memory may differ.
    let digest = |json: &Value| -> Result<Rates, Box<dyn Error>> {
        let apps = field(field(json, "items")?, "apps")?
            .as_array()
            .ok_or("apps is not an array")?;
        apps.iter()
            .map(|a| {
                Ok((
                    text(a, "name")?.to_owned(),
                    field(a, "up_bps")?.to_string(),
                    field(a, "down_bps")?.to_string(),
                ))
            })
            .collect()
    };
    let (a, b) = (digest(&first)?, digest(&second)?);
    assert!(!a.is_empty());
    assert_eq!(a, b);
    assert!(a.iter().any(|(name, ..)| name == "curl.exe"));

    let items = field(&first, "items")?;
    assert_eq!(text(field(items, "etw")?, "status")?, "running");
    assert_eq!(field(&first, "count")?.as_u64(), Some(a.len() as u64));

    let apps = field(items, "apps")?.as_array().ok_or("apps")?;
    for conn in apps
        .iter()
        .flat_map(|a| field(a, "connections").ok().and_then(Value::as_array))
        .flatten()
    {
        if let Some(remote) = conn.get("remote").and_then(Value::as_str) {
            let addr: SocketAddr = remote.parse()?;
            assert!(in_documentation_range(addr.ip()), "{remote} is a real host");
        }
    }
    Ok(())
}
