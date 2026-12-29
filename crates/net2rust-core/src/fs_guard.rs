//! Bounded regular-file reading helpers with symlink and Windows reparse-point rejection.

use std::fs::{self, File, Metadata};
use std::io::Read as _;
use std::path::Path;

use crate::{NetError, NetResult};

/// Maximum size for offline JSON/text fixture files read into memory (64 MiB).
pub const MAX_FIXTURE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum size for offline GeoIP/OUI CSV database override files read into memory (128 MiB).
pub const MAX_DB_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Returns `true` if `meta` represents a Windows reparse point (junction, symlink, etc.).
pub fn is_windows_reparse_point(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Returns `true` if `path` exists as a regular non-symlink, non-reparse file.
pub fn is_regular_non_symlink_file(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| {
        !meta.file_type().is_symlink() && !is_windows_reparse_point(&meta) && meta.file_type().is_file()
    })
}

/// Reads a regular, non-symlink file into memory up to `max_bytes`.
///
/// Rejects symlinks, Windows reparse points, directories/FIFOs/devices, and files exceeding
/// `max_bytes` (including concurrent growth past `max_bytes` via `.take(max_bytes + 1)`).
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64, label: &str) -> NetResult<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(NetError::InvalidInput(format!(
            "refusing symlink, reparse point, or non-regular {label} '{}'",
            path.display()
        )));
    }
    if meta.len() > max_bytes {
        return Err(NetError::InvalidInput(format!(
            "{label} '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            meta.len()
        )));
    }

    let file = File::open(path)?;
    let open_meta = file.metadata()?;
    if open_meta.file_type().is_symlink() || is_windows_reparse_point(&open_meta) || !open_meta.file_type().is_file() {
        return Err(NetError::InvalidInput(format!(
            "refusing symlink, reparse point, or non-regular {label} '{}'",
            path.display()
        )));
    }
    if open_meta.len() > max_bytes {
        return Err(NetError::InvalidInput(format!(
            "{label} '{}' ({} bytes) exceeds maximum allowed size ({max_bytes} bytes)",
            path.display(),
            open_meta.len()
        )));
    }

    let cap = max_bytes.saturating_add(1);
    let mut buf = Vec::new();
    file.take(cap).read_to_end(&mut buf)?;
    if (buf.len() as u64) > max_bytes {
        return Err(NetError::InvalidInput(format!(
            "{label} '{}' grew past maximum allowed size ({max_bytes} bytes)",
            path.display()
        )));
    }
    Ok(buf)
}

/// Reads a UTF-8 regular, non-symlink file into memory up to `max_bytes`.
pub fn read_regular_text_bounded(path: &Path, max_bytes: u64, label: &str) -> NetResult<String> {
    let bytes = read_regular_file_bounded(path, max_bytes, label)?;
    String::from_utf8(bytes)
        .map_err(|e| NetError::ParseError(format!("invalid UTF-8 in {label} '{}': {e}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(label: &str) -> std::path::PathBuf {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!("net2rust_fs_guard_{label}_{}_{nanos}", std::process::id()))
    }

    #[test]
    fn reads_small_regular_file_and_rejects_oversized_or_dir() {
        let path = temp_path("ok");
        fs::write(&path, b"hello").unwrap();
        assert!(is_regular_non_symlink_file(&path));
        assert_eq!(read_regular_text_bounded(&path, 10, "test file").unwrap(), "hello");
        assert!(read_regular_file_bounded(&path, 4, "test file").is_err());
        let _ = fs::remove_file(&path);

        let dir = temp_path("dir");
        fs::create_dir_all(&dir).unwrap();
        assert!(!is_regular_non_symlink_file(&dir));
        assert!(read_regular_file_bounded(&dir, 1024, "test dir").is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rejects_symlink() {
        let target = temp_path("sym_target");
        let link = temp_path("sym_link");
        fs::write(&target, b"secret").unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(!is_regular_non_symlink_file(&link));
        assert!(read_regular_file_bounded(&link, 1024, "test link").is_err());
        let _ = fs::remove_file(&link);
        let _ = fs::remove_file(&target);
    }
}
