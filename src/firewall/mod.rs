//! Firewall worker: owns the WFP engine on a dedicated thread.
//!
//! The engine `HANDLE` must stay on one thread, and every `Fwpm*` call is an RPC to
//! the Base Filtering Engine service that can take milliseconds. The UI therefore
//! only sends [`FirewallCommand`]s and reacts to [`FirewallEvent`]s.

use std::collections::HashMap;
use std::io;
use std::thread::{self, JoinHandle};

use crossbeam_channel::{Receiver, Sender, bounded};

use crate::model::SocketState;
use crate::sys::iphlp;
use crate::sys::wfp::{BlockRule, WfpEngine};

#[derive(Debug, Clone)]
pub enum FirewallCommand {
    Block {
        key: String,
        path: String,
        pids: Vec<u32>,
    },
    Unblock {
        key: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallEvent {
    Blocked {
        key: String,
        reset_connections: usize,
    },
    Unblocked {
        key: String,
    },
    Error {
        key: String,
        message: String,
    },
}

pub struct FirewallHandle {
    tx: Option<Sender<FirewallCommand>>,
    pub events: Receiver<FirewallEvent>,
    thread: Option<JoinHandle<()>>,
}

impl FirewallHandle {
    /// Queues a command. Returns `false` if the queue is full (UI shows an error).
    pub fn send(&self, cmd: FirewallCommand) -> bool {
        self.tx.as_ref().is_some_and(|tx| tx.try_send(cmd).is_ok())
    }

    /// Closes the queue and waits: the worker drops the engine, which removes all filters.
    pub fn stop(mut self) {
        self.tx.take();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Resets established IPv4 TCP connections owned by `pids` (admin only).
/// ALE_AUTH_CONNECT only stops *new* connections; this ends the existing ones.
/// Returns how many connections were reset.
fn reset_tcp_connections(pids: &[u32]) -> usize {
    let Ok(rows) = iphlp::tcp4_rows() else {
        return 0;
    };
    rows.iter()
        .filter(|r| {
            pids.contains(&r.dwOwningPid)
                && SocketState::from_mib(r.dwState) == SocketState::Established
        })
        .filter(|r| iphlp::delete_tcb(r))
        .count()
}

/// Spawns the firewall thread. The engine is opened lazily on the first block request.
pub fn spawn(on_event: Box<dyn Fn() + Send>) -> io::Result<FirewallHandle> {
    let (cmd_tx, cmd_rx) = bounded::<FirewallCommand>(32);
    let (ev_tx, ev_rx) = bounded::<FirewallEvent>(64);
    let thread = thread::Builder::new()
        .name("firewall".into())
        .spawn(move || {
            let mut engine: Option<WfpEngine> = None;
            let mut rules: HashMap<String, BlockRule> = HashMap::new();
            for cmd in cmd_rx.iter() {
                let event = match cmd {
                    FirewallCommand::Block { key, path, pids } => {
                        if rules.contains_key(&key) {
                            FirewallEvent::Blocked {
                                key,
                                reset_connections: 0,
                            }
                        } else {
                            let opened = match engine.as_mut() {
                                Some(e) => Ok(e),
                                None => WfpEngine::open().map(|e| engine.insert(e)),
                            };
                            match opened.and_then(|e| e.block_app(&path)) {
                                Ok(rule) => {
                                    rules.insert(key.clone(), rule);
                                    let reset = reset_tcp_connections(&pids);
                                    FirewallEvent::Blocked {
                                        key,
                                        reset_connections: reset,
                                    }
                                }
                                Err(err) => FirewallEvent::Error {
                                    key,
                                    message: err.to_string(),
                                },
                            }
                        }
                    }
                    FirewallCommand::Unblock { key } => match rules.remove(&key) {
                        Some(rule) => match engine.as_mut().map(|e| e.unblock(rule)) {
                            Some(Ok(())) | None => FirewallEvent::Unblocked { key },
                            Some(Err(err)) => FirewallEvent::Error {
                                key,
                                message: err.to_string(),
                            },
                        },
                        None => FirewallEvent::Unblocked { key },
                    },
                };
                let _ = ev_tx.try_send(event);
                on_event();
            }
            // Channel closed → drop engine → BFE removes every dynamic filter.
            drop(engine);
        })?;

    Ok(FirewallHandle {
        tx: Some(cmd_tx),
        events: ev_rx,
        thread: Some(thread),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn unblock_of_unknown_app_is_a_no_op() {
        let fw = spawn(Box::new(|| {})).unwrap();
        assert!(fw.send(FirewallCommand::Unblock { key: "x".into() }));
        let ev = fw.events.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(ev, FirewallEvent::Unblocked { key: "x".into() });
        fw.stop();
    }

    #[test]
    fn block_reports_result_without_hanging() {
        let fw = spawn(Box::new(|| {})).unwrap();
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        fw.send(FirewallCommand::Block {
            key: "self".into(),
            path: exe,
            pids: vec![],
        });
        let ev = fw.events.recv_timeout(Duration::from_secs(10)).unwrap();
        if crate::sys::privilege::is_elevated() {
            assert!(matches!(ev, FirewallEvent::Blocked { .. }), "{ev:?}");
        } else {
            assert!(matches!(ev, FirewallEvent::Error { .. }), "{ev:?}");
        }
        fw.stop();
    }
}
