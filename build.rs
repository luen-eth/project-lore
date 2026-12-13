use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=LORE_BUILD_SHA");
    println!("cargo:rerun-if-env-changed=LORE_BUILD_EPOCH");
    if std::path::Path::new(".git/HEAD").exists() {
        println!("cargo:rerun-if-changed=.git/HEAD");
    }

    let sha = std::env::var("LORE_BUILD_SHA")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| git(&["rev-parse", "--short=12", "HEAD"]))
        .unwrap_or_default();
    let epoch = std::env::var("LORE_BUILD_EPOCH")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .or_else(|| git(&["show", "-s", "--format=%ct", "HEAD"]))
        .unwrap_or_else(|| "0".to_string());

    println!("cargo:rustc-env=LORE_BUILD_SHA={sha}");
    println!("cargo:rustc-env=LORE_BUILD_EPOCH={epoch}");
}
