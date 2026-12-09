//! Private service credentials mounted by Compose, or legacy explicit values.
//! A file is an input credential, never a request to generate or rotate one.

use std::{
    fs::OpenOptions,
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

use anyhow::{Context, Result, bail};
use rustix::fs::OFlags;

/// A token of up to 8192 bytes, followed by the initializer's final newline.
pub const MAX_SERVICE_TOKEN_BYTES: usize = 8193;
pub const MAX_RUNNER_MANIFEST_BYTES: usize = 64 * 1024;

/// Read a legacy environment value or its private file counterpart. Supplying
/// both is accepted only when they agree; the error never contains a secret.
/// Missing values return an empty string, leaving the caller's optional/required
/// policy and token-format validation unchanged.
pub fn env_or_file(value_var: &str, file_var: &str, maximum: usize) -> Result<String> {
    let explicit = match std::env::var(value_var) {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => String::new(),
        Err(_) => bail!("{value_var} must contain valid UTF-8"),
    };
    if explicit.len() > maximum {
        bail!("{value_var} exceeds the service credential size limit");
    }
    let explicit = explicit.trim();
    let path = std::env::var_os(file_var).filter(|path| !path.is_empty());
    let Some(path) = path else {
        return Ok(explicit.to_owned());
    };
    let value = read_private(Path::new(&path), maximum)
        .with_context(|| format!("reading {file_var}"))?;
    let value = value.trim();
    if value.is_empty() {
        bail!("{file_var} names an empty service credential file");
    }
    if !explicit.is_empty() && explicit != value {
        bail!("{value_var} and {file_var} contain different values");
    }
    Ok(value.to_owned())
}

fn read_private(path: &Path, maximum: usize) -> Result<String> {
    // NONBLOCK prevents a FIFO from hanging startup before its type is checked.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(path)
        .context("opening the service credential file")?;
    let metadata = file.metadata().context("reading service credential metadata")?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        bail!("a service credential must be a regular file without hard links");
    }
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        bail!("a service credential file must belong to the service user");
    }
    if metadata.mode() & 0o7777 != 0o600 {
        bail!("a service credential file must have mode 0600");
    }
    if metadata.len() == 0 || metadata.len() > maximum as u64 {
        bail!("a service credential file has an invalid size");
    }
    let mut bytes = Vec::new();
    file.take(maximum.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .context("reading the service credential")?;
    if bytes.len() > maximum {
        bail!("a service credential file exceeds the size limit");
    }
    String::from_utf8(bytes).context("a service credential file must contain valid UTF-8")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn private_files_are_bounded_and_links_or_open_permissions_are_refused() {
        let dir = crate::testdir::temp(format!("lore-service-secrets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("token");
        std::fs::write(&file, "fixture-service-token-for-file-tests\n").unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_private(&file, 128).is_ok());
        assert!(read_private(&file, 8).is_err());
        let link = dir.join("link");
        symlink(&file, &link).unwrap();
        assert!(read_private(&link, 128).is_err());
        std::fs::remove_file(&link).unwrap();
        std::fs::hard_link(&file, &link).unwrap();
        assert!(read_private(&file, 128).is_err());
        std::fs::remove_file(&link).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_private(&file, 128).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
