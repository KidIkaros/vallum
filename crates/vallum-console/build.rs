// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;

/// `(relative URI path, absolute filesystem path)` for every file under `dir`.
/// A build script has no recovery path: any unreadable entry must fail the
/// build loudly, because a silent skip ships a binary that 404s the very
/// assets this table exists to guarantee.
fn dist_files(dir: &Path, base: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    let entries =
        fs::read_dir(dir).unwrap_or_else(|err| panic!("cannot read {}: {err}", dir.display()));
    for entry in entries {
        let path = entry
            .unwrap_or_else(|err| panic!("cannot read an entry in {}: {err}", dir.display()))
            .path();
        if path.is_dir() {
            files.extend(dist_files(&path, base));
        } else if path.is_file() {
            files.push((
                path.strip_prefix(base)
                    .unwrap_or_else(|_| panic!("dist walk escaped the ui dist"))
                    .to_string_lossy()
                    .replace('\\', "/"),
                fs::canonicalize(&path)
                    .unwrap_or_else(|_| panic!("cannot canonicalize {}", path.display()))
                    .to_string_lossy()
                    .into_owned(),
            ));
        }
    }
    files
}

fn main() {
    // The UI source lives in the shell crate: one pipeline, embedded per
    // transport — Tauri's codegen for the webview binary, this table for
    // the WebKit-free one (ADR-0058).
    let dist_dir = Path::new("../vallum-gui/ui/dist");
    println!("cargo:rerun-if-changed={}", dist_dir.display());
    let mut files = if dist_dir.join("index.html").exists() {
        dist_files(dist_dir, dist_dir)
    } else {
        // A fresh clone has no vite build yet. Embed the same placeholder
        // the shell crate materialises, so the binary still serves a page
        // that says how the real UI is built instead of 404ing everything.
        Vec::new()
    };
    files.sort();
    for (_, absolute) in &files {
        println!("cargo:rerun-if-changed={absolute}");
    }
    let Some(out_dir) = std::env::var_os("OUT_DIR") else {
        panic!("OUT_DIR is not set for the build script");
    };
    if files.is_empty() {
        let stub_dir = Path::new(&out_dir).join("ui-stub");
        if let Err(err) = fs::create_dir_all(&stub_dir) {
            panic!("failed to create the ui stub directory: {err}");
        }
        let stub = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Vallum</title></head><body><p>Run <code>npm run build</code> inside <code>crates/vallum-gui/ui</code> to populate the UI bundle.</p></body></html>\n";
        let stub_path = stub_dir.join("index.html");
        if let Err(err) = fs::write(&stub_path, stub) {
            panic!("failed to write the ui stub: {err}");
        }
        files.push((
            "index.html".to_owned(),
            stub_path.to_string_lossy().into_owned(),
        ));
    }
    let rows: String = files
        .iter()
        .map(|(relative, absolute)| format!("    ({relative:?}, include_bytes!({absolute:?})),\n"))
        .collect();
    let generated = format!("pub(crate) static EMBEDDED_UI: &[(&str, &[u8])] = &[\n{rows}];\n");
    let out_path = Path::new(&out_dir).join("embedded_ui.rs");
    if let Err(err) = fs::write(&out_path, generated) {
        panic!("failed to generate the embedded UI table: {err}");
    }
}
