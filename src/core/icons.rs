//! Executable icon extraction on a dedicated worker thread.
//!
//! `SHGetFileInfoW` → `HICON` → `GetIconInfo` + `GetDIBits` → RGBA pixels.

use std::thread;

use crossbeam_channel::{Receiver, Sender, bounded};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAP, BITMAPINFO, BITMAPINFOHEADER, CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC,
    DeleteObject, GetDIBits, GetObjectW, HBITMAP, HGDIOBJ,
};
use windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES;
use windows::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows::Win32::UI::Shell::{SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON, SHGetFileInfoW};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};
use windows::core::HSTRING;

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
pub fn spawn(on_ready: Box<dyn Fn() + Send>) -> IconWorker {
    let (req_tx, req_rx) = bounded::<String>(256);
    let (res_tx, res_rx) = bounded::<Option<IconImage>>(256);
    thread::Builder::new()
        .name("icons".into())
        .spawn(move || {
            // SAFETY: initialises COM for this thread only; the shell APIs need it.
            unsafe {
                let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            }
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
        })
        .expect("spawn icon thread");
    IconWorker {
        requests: req_tx,
        results: res_rx,
    }
}

fn gdi(h: HBITMAP) -> HGDIOBJ {
    HGDIOBJ(h.0)
}

/// Reads a 32-bpp top-down copy of `hbm`.
fn bitmap_bits(hbm: HBITMAP, width: i32, height: i32) -> Option<Vec<u8>> {
    let mut info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: width,
            biHeight: -height, // negative = top-down rows
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB.0,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut buf = vec![0u8; (width * height * 4) as usize];
    // SAFETY: a memory DC is created and deleted locally; `buf` holds exactly
    // width*height 32-bit pixels as described by `info`.
    unsafe {
        let dc = CreateCompatibleDC(None);
        let lines = GetDIBits(
            dc,
            hbm,
            0,
            height as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut info,
            DIB_RGB_COLORS,
        );
        let _ = DeleteDC(dc);
        (lines == height).then_some(buf)
    }
}

fn load_icon(path: &str) -> Option<(usize, usize, Vec<u8>)> {
    let mut sfi = SHFILEINFOW::default();
    // SAFETY: `sfi` is a valid out-struct of the declared size.
    let ok = unsafe {
        SHGetFileInfoW(
            &HSTRING::from(path),
            FILE_FLAGS_AND_ATTRIBUTES(0),
            Some(&mut sfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if ok == 0 || sfi.hIcon.is_invalid() {
        return None;
    }

    let mut ii = ICONINFO::default();
    // SAFETY: `sfi.hIcon` is a valid icon we own; `ii` receives two bitmaps we must free.
    unsafe {
        if GetIconInfo(sfi.hIcon, &mut ii).is_err() {
            let _ = DestroyIcon(sfi.hIcon);
            return None;
        }
        let mut bm = BITMAP::default();
        let got = GetObjectW(
            gdi(ii.hbmColor),
            std::mem::size_of::<BITMAP>() as i32,
            Some((&mut bm as *mut BITMAP).cast()),
        );
        let (w, h) = (bm.bmWidth, bm.bmHeight);
        let out = if got == 0 || w <= 0 || h <= 0 || w > 256 || h > 256 {
            None
        } else {
            bitmap_bits(ii.hbmColor, w, h).map(|mut bgra| {
                let has_alpha = bgra.chunks_exact(4).any(|p| p[3] != 0);
                let mask = if has_alpha {
                    None
                } else {
                    bitmap_bits(ii.hbmMask, w, h)
                };
                for (i, px) in bgra.chunks_exact_mut(4).enumerate() {
                    px.swap(0, 2); // BGRA → RGBA
                    if !has_alpha {
                        // Mask: white = transparent, black = opaque.
                        let transparent = mask.as_ref().is_some_and(|m| m[i * 4] != 0);
                        px[3] = if transparent { 0 } else { 255 };
                    }
                }
                (w as usize, h as usize, bgra)
            })
        };
        let _ = DeleteObject(gdi(ii.hbmColor));
        let _ = DeleteObject(gdi(ii.hbmMask));
        let _ = DestroyIcon(sfi.hIcon);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_icon_of_system_binary() {
        let notepad = std::env::var("WINDIR").unwrap_or_else(|_| "C:\\Windows".into())
            + "\\System32\\notepad.exe";
        // SAFETY: test thread COM init, mirrors the worker.
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
        }
        let (w, h, rgba) = load_icon(&notepad).expect("notepad has an icon");
        assert!(w >= 16 && h >= 16);
        assert_eq!(rgba.len(), w * h * 4);
        assert!(
            rgba.chunks_exact(4).any(|p| p[3] > 0),
            "icon is not fully transparent"
        );
    }

    #[test]
    fn missing_file_yields_none_or_generic() {
        // Shell may return a generic icon for unknown paths; it must never panic.
        let _ = load_icon("Z:\\definitely\\missing.exe");
    }
}
