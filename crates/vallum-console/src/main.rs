// SPDX-License-Identifier: Apache-2.0

// vallum-console — the operations console over loopback HTTP, for machines
// whose WebKitGTK cannot even start. The same commands as the desktop
// console, served by a binary that has never heard of a webview.

use std::path::PathBuf;
use std::sync::Arc;

use vallum_console::serve;
use vallum_console::Console;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("vallum-console — the Vallum operations console over loopback HTTP");
        println!();
        println!("usage: vallum-console [--port N] [--ui DIR]");
        println!();
        println!("  --port N   listen port (default 7317, loopback only)");
        println!("  --ui DIR   serve the UI assets from DIR instead of the embedded copy");
        println!();
        println!("open http://127.0.0.1:7317 in any browser. The desktop console");
        println!("(vallum-gui) is the same console in a native window; this binary is the");
        println!("fallback for machines where its WebKitGTK runtime cannot start.");
        return;
    }
    let port = args
        .iter()
        .position(|arg| arg == "--port")
        .and_then(|at| args.get(at + 1))
        .and_then(|value| value.parse().ok())
        .unwrap_or(7317u16);
    let ui = args
        .iter()
        .position(|arg| arg == "--ui")
        .and_then(|at| args.get(at + 1))
        .cloned()
        .or_else(|| std::env::var("VALLUM_UI_DIR").ok())
        .unwrap_or_else(|| {
            // Dev fallback: search ancestors of the cwd and the executable
            // for the UI dist. A baked-in absolute path would name the build
            // host — the release gate greps every shipped binary for it.
            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()));
            for root in std::env::current_dir().into_iter().chain(exe_dir) {
                for anc in root.ancestors() {
                    let cand = anc.join("crates/vallum-gui/ui/dist");
                    if cand.is_dir() {
                        return cand.to_string_lossy().into_owned();
                    }
                }
            }
            "ui/dist".to_owned()
        });
    let console = Arc::new(Console::new());
    if let Err(error) = serve::serve(port, PathBuf::from(ui), console) {
        eprintln!("vallum-console: {error}");
        std::process::exit(1);
    }
}
