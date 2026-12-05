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
                    .unwrap_or_else(|_| panic!("dist walk escaped ui/dist"))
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
    // Allow a fresh `cargo build --workspace` to succeed even before `ui/dist`
    // has been compiled with Vite; `tauri_build` requires `frontendDist` to exist.
    let dist_dir = Path::new("ui/dist");
    let index = dist_dir.join("index.html");
    if !index.exists() {
        if let Err(err) = fs::create_dir_all(dist_dir) {
            panic!("failed to create placeholder ui/dist directory: {err}");
        }
        let stub = "<!doctype html><html><head><meta charset=\"utf-8\"><title>Vallum</title></head><body><p>Run <code>npm run build</code> inside <code>crates/vallum-gui/ui</code> to populate the UI bundle.</p></body></html>\n";
        if let Err(err) = fs::write(&index, stub) {
            panic!("failed to write placeholder ui/dist/index.html: {err}");
        }
    }

    // `--serve` is an installed transport, not a dev server: it cannot depend on
    // a source checkout's relative ui/dist. Embed the same frontend artifacts
    // Tauri embeds, then let a filesystem override win in development. The file
    // names are content-hashed by Vite, so generate the table rather than
    // hard-coding names that change every UI build. Accepted cost, recorded:
    // the release binary carries the dist twice — Tauri's frontendDist embedding
    // for the webview and this table for the HTTP transport. One shared asset
    // pipeline is the end state, but it is the same decision as the `--serve`
    // transport split (#54), not a local fix.
    let mut files = dist_files(dist_dir, dist_dir);
    files.sort();
    println!("cargo:rerun-if-changed=ui/dist");
    for (_, absolute) in &files {
        println!("cargo:rerun-if-changed={absolute}");
    }
    let rows: String = files
        .iter()
        .map(|(relative, absolute)| format!("    ({relative:?}, include_bytes!({absolute:?})),\n"))
        .collect();
    let generated = format!("pub(crate) static EMBEDDED_UI: &[(&str, &[u8])] = &[\n{rows}];\n");
    let Some(out_dir) = std::env::var_os("OUT_DIR") else {
        panic!("OUT_DIR is not set for the build script");
    };
    let out_path = Path::new(&out_dir).join("embedded_ui.rs");
    if let Err(err) = fs::write(&out_path, generated) {
        panic!("failed to generate the embedded UI table: {err}");
    }

    tauri_build::build();
}
