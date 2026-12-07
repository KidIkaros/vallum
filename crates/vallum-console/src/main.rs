// SPDX-License-Identifier: Apache-2.0

// vallum-console — the operations console over loopback HTTP, for machines
// whose WebKitGTK cannot even start. The same commands as the desktop
// console, served by a binary that has never heard of a webview.

use std::io::IsTerminal;
use std::path::PathBuf;
use std::sync::Arc;

use vallum_console::serve;
use vallum_console::Console;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        println!("vallum-console — the Vallum operations console over loopback HTTP");
        println!();
        println!("usage: vallum-console [--port N] [--ui DIR] [--open | --no-open]");
        println!();
        println!("  --port N     listen port (default 7317, auto-falls back if busy)");
        println!("  --ui DIR     serve the UI assets from DIR instead of the embedded copy");
        println!("  --open       open the authenticated URL in your default browser");
        println!("  --no-open    print the authenticated URL without opening a browser");
        println!();
        println!("When run in an interactive terminal, vallum-console prints a one-time");
        println!("tokenized URL (http://127.0.0.1:<port>/?token=...) and opens it in your");
        println!("browser automatically. The desktop console (vallum-gui) is the same UI");
        println!("in a native window; this binary works on any machine without WebKitGTK.");
        return;
    }
    let port_arg = args
        .iter()
        .position(|arg| arg == "--port")
        .and_then(|at| args.get(at + 1))
        .and_then(|value| value.parse().ok());
    let explicit_port = port_arg.is_some();
    let port = port_arg.unwrap_or(7317u16);
    let open_browser = if args.iter().any(|arg| arg == "--no-open") {
        false
    } else if args.iter().any(|arg| arg == "--open") {
        true
    } else {
        std::io::stderr().is_terminal()
    };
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
    let options = serve::ServeOptions {
        explicit_port,
        open_browser,
    };
    if let Err(error) = serve::serve_with_options(port, PathBuf::from(ui), console, options) {
        eprintln!("vallum-console: {error}");
        std::process::exit(1);
    }
}
