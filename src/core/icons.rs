//! Executable icon extraction on a dedicated worker thread.

use std::io;
use std::thread;

use crossbeam_channel::{Receiver, Sender, bounded};

use crate::sys::icons::{init_com_thread, load_icon};

/// Decoded icon in straight RGBA8.
pub struct IconImage {
    pub path: String,
    pub width: usize,
    pub height: usize,
    pub rgba: Vec<u8>,
}

pub struct IconWorker {
    pub requests: Sender<String>,
    pub results: Receiver<Option<IconImage>>,
}

/// Spawns the worker. `on_ready` is called after each result (e.g. to request a repaint).
pub fn spawn(on_ready: Box<dyn Fn() + Send>) -> io::Result<IconWorker> {
    let (req_tx, req_rx) = bounded::<String>(256);
    let (res_tx, res_rx) = bounded::<Option<IconImage>>(256);
    thread::Builder::new().name("icons".into()).spawn(move || {
        init_com_thread();
        for path in req_rx.iter() {
            let img = load_icon(&path).map(|(w, h, rgba)| IconImage {
                path: path.clone(),
                width: w,
                height: h,
                rgba,
            });
            // Report failures too so the UI stops waiting for this path.
            let result = img.or(Some(IconImage {
                path,
                width: 0,
                height: 0,
                rgba: Vec::new(),
            }));
            if res_tx.send(result).is_err() {
                break;
            }
            on_ready();
        }
    })?;
    Ok(IconWorker {
        requests: req_tx,
        results: res_rx,
    })
}
