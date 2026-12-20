use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn build_guest(crate_dir: &Path, artifact_name: &str, out_dir: &Path) {
    let manifest = crate_dir.join("Cargo.toml");
    let target_dir = crate_dir.join("target");

    println!("cargo:rerun-if-changed={}", manifest.display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("Cargo.lock").display());
    println!("cargo:rerun-if-changed={}", crate_dir.join("src").display());

    let cargo = env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = Command::new(cargo);
    cmd.arg("build")
        .arg("--manifest-path")
        .arg(&manifest)
        .arg("--target")
        .arg("wasm32-wasip1")
        .arg("--release")
        .arg("--locked")
        .arg("--target-dir")
        .arg(&target_dir)
        // Strip host RUSTFLAGS so host lint/codegen flags never leak into wasm32 cross-compile.
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env_remove("RUSTC_WRAPPER");

    let status = cmd.status().unwrap_or_else(|err| {
        panic!("failed to invoke cargo to build Wasm guest {}: {err}", manifest.display());
    });

    if !status.success() {
        panic!(
            "failed to build Wasm guest {} for wasm32-wasip1 (hint: run `rustup target add wasm32-wasip1`)",
            manifest.display()
        );
    }

    let built = target_dir
        .join("wasm32-wasip1")
        .join("release")
        .join(artifact_name);
    let dest = out_dir.join(artifact_name);
    fs::copy(&built, &dest).unwrap_or_else(|err| {
        panic!(
            "failed to copy compiled Wasm guest {} -> {}: {err}",
            built.display(),
            dest.display()
        );
    });
}

fn main() {
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let crates_dir = manifest_dir.parent().expect("crates dir");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    if env::var_os("CARGO_FEATURE_POSIX").is_some() {
        build_guest(&crates_dir.join("minuki-wasm-sh"), "minuki_wasm_sh.wasm", &out_dir);
    }
    if env::var_os("CARGO_FEATURE_JS").is_some() {
        build_guest(&crates_dir.join("minuki-wasm-js"), "minuki_wasm_js.wasm", &out_dir);
    }
}
