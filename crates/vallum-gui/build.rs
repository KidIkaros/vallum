// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::path::Path;

fn dist_files(dir: &Path, base: &Path, out: &mut Vec<(String, String)>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            dist_files(&path, base, out);
        } else if path.is_file() {
            let relative = path
                .strip_prefix(base)
                .unwrap_or_else(|_| panic!("dist walk escaped ui/dist"))
                .to_string_lossy()
                .replace('\\', "/");
            out.push((
                relative,
                fs::canonicalize(&path)
                    .unwrap_or_else(|_| panic!("cannot canonicalize {}", path.display()))
                    .to_string_lossy()
                    .into_owned(),
            ));
        }
    }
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
    // hard-coding names that change every UI build.
    let mut files = Vec::new();
    dist_files(dist_dir, dist_dir, &mut files);
    files.sort();
    let mut generated = String::from("pub(crate) static EMBEDDED_UI: &[(&str, &[u8])] = &[\n");
    println!("cargo:rerun-if-changed=ui/dist");
    for (relative, absolute) in &files {
        println!("cargo:rerun-if-changed={absolute}");
        generated.push_str(&format!(
            "    ({relative:?}, include_bytes!({absolute:?})),\n"
        ));
    }
    generated.push_str("];\n");
    let Some(out_dir) = std::env::var_os("OUT_DIR") else {
        panic!("OUT_DIR is not set for the build script");
    };
    let out_path = Path::new(&out_dir).join("embedded_ui.rs");
    if let Err(err) = fs::write(&out_path, generated) {
        panic!("failed to generate the embedded UI table: {err}");
    }

    tauri_build::build();
}
