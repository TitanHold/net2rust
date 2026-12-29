//! Report rendering and SHA-256/SHA-512 Merkle chain-of-custody manifest builder and verifier.

use std::fs;
use std::path::Path;

use guap_table::TableData;

use super::*;

pub fn render_report(data: &TableData, format: ExportFormat, opts: &ReportOptions) -> Result<Vec<u8>, ReportError> {
    let rendered = if opts.enforce_r4_redaction {
        let clean = sanitize_table_for_report(data);
        let clean_export = sanitize_export_options(&opts.export);
        export_table(&clean, format, &clean_export)?
    } else {
        export_table(data, format, &opts.export)?
    };
    if opts.enforce_r4_redaction {
        assert_r4_clean_for_format(&rendered, format)?;
    }
    Ok(rendered)
}

pub fn format_file_extension(format: ExportFormat) -> &'static str {
    match format {
        ExportFormat::HtmlVertical => "vertical.html",
        other => other.extension(),
    }
}

#[derive(Debug, Clone)]
pub struct CustodyManifestBuilder {
    tool_id: String,
    tool_version: String,
    leaves: Vec<CustodyLeaf>,
}

impl CustodyManifestBuilder {
    pub fn new(tool_id: impl Into<String>, tool_version: impl Into<String>) -> Self {
        Self {
            tool_id: tool_id.into(),
            tool_version: tool_version.into(),
            leaves: Vec::new(),
        }
    }

    pub fn add_artifact(&mut self, path: &Path, bytes: &[u8]) -> &mut Self {
        let index = self.leaves.len();
        self.leaves.push(CustodyLeaf {
            index,
            path: path.display().to_string(),
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(bytes),
            sha512: sha512_hex(bytes),
        });
        self
    }

    pub fn add_existing_file(&mut self, path: &Path) -> Result<&mut Self, ReportError> {
        check_no_symlink_components(path)?;
        let bytes = net2rust_core::read_regular_file_bounded(path, MAX_CUSTODY_ARTIFACT_BYTES, "custody artifact")?;
        self.add_artifact(path, &bytes);
        Ok(self)
    }

    pub fn build(self) -> CustodyManifest {
        build_custody_manifest(self.tool_id, self.tool_version, self.leaves)
    }

    pub fn write_to(self, path: &Path) -> Result<CustodyManifest, ReportError> {
        let manifest = self.build();
        write_custody_manifest_json(&manifest, path)?;
        Ok(manifest)
    }
}

fn check_no_symlink_components(path: &Path) -> Result<(), ReportError> {
    let mut prefix = std::path::PathBuf::new();
    for comp in path.components() {
        prefix.push(comp);
        match comp {
            std::path::Component::Prefix(_) | std::path::Component::RootDir | std::path::Component::CurDir => continue,
            std::path::Component::ParentDir => {
                return Err(ReportError::InvalidArgument(format!(
                    "parent-directory ('..') traversal is prohibited in report path '{}'",
                    path.display()
                )));
            }
            std::path::Component::Normal(_) => match fs::symlink_metadata(&prefix) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || net2rust_core::is_windows_reparse_point(&meta) {
                        #[cfg(target_os = "macos")]
                        if matches!(prefix.as_os_str().to_str(), Some("/var" | "/tmp" | "/etc")) {
                            continue;
                        }
                        return Err(ReportError::InvalidArgument(format!(
                            "refusing symlink or reparse point in report path '{}'",
                            prefix.display()
                        )));
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(ReportError::Io(err)),
            },
        }
    }
    Ok(())
}

pub(crate) const MAX_CUSTODY_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;
pub(crate) const MAX_CUSTODY_MANIFEST_BYTES: u64 = 16 * 1024 * 1024;

pub fn write_bytes_atomic_no_symlink(path: &Path, bytes: &[u8]) -> Result<(), ReportError> {
    use std::io::Write as _;

    check_no_symlink_components(path)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    check_no_symlink_components(path)?;

    let parent_dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("report");
    let pid = std::process::id();
    let nanos = chrono::Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let mut temp_path = parent_dir.join(format!(".{file_name}.{pid}.{nanos}.tmp"));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = match opts.open(&temp_path) {
        Ok(f) => f,
        Err(_) => {
            temp_path = parent_dir.join(format!(".{file_name}.{pid}.{nanos}.1.tmp"));
            opts.open(&temp_path)?
        }
    };
    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&temp_path);
        return Err(ReportError::Io(err));
    }
    if let Err(err) = check_no_symlink_components(path) {
        let _ = fs::remove_file(&temp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(ReportError::Io(err));
    }
    Ok(())
}

fn validate_base_stem(base_stem: &str) -> Result<String, ReportError> {
    let trimmed = base_stem.trim();
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        return Err(ReportError::InvalidArgument(
            "base_stem must not be empty or dot-only".to_string(),
        ));
    }
    if trimmed.contains(['/', '\\', ':', '\0']) || trimmed.chars().any(char::is_control) || trimmed.contains("..") {
        return Err(ReportError::InvalidArgument(format!(
            "base_stem '{base_stem}' must not contain path separators, ':', '..', or control characters"
        )));
    }
    let sanitized = guap_table::path_guard::sanitize_export_filename_stem(trimmed);
    if sanitized != trimmed {
        return Err(ReportError::InvalidArgument(format!(
            "base_stem '{base_stem}' contains invalid or reserved filename characters"
        )));
    }
    Ok(sanitized)
}

pub fn export_table_formats(
    data: &TableData,
    output_dir: &Path,
    base_stem: &str,
    formats: &[ExportFormat],
    opts: &ReportOptions,
) -> Result<CustodyManifest, ReportError> {
    if formats.is_empty() {
        return Err(ReportError::InvalidArgument(
            "at least one export format must be specified".to_string(),
        ));
    }
    let safe_stem = validate_base_stem(base_stem)?;

    check_no_symlink_components(output_dir)?;
    fs::create_dir_all(output_dir)?;

    let (clean_data, clean_export) = if opts.enforce_r4_redaction {
        (sanitize_table_for_report(data), sanitize_export_options(&opts.export))
    } else {
        (data.clone(), opts.export.clone())
    };

    let mut builder = CustodyManifestBuilder::new(&clean_data.schema.tool_id, &clean_export.tool_version);
    for &fmt in formats {
        let ext = format_file_extension(fmt);
        let artifact_path = output_dir.join(format!("{safe_stem}.{ext}"));
        let bytes = export_table(&clean_data, fmt, &clean_export)?;
        if opts.enforce_r4_redaction {
            assert_r4_clean_for_format(&bytes, fmt)?;
        }
        write_bytes_atomic_no_symlink(&artifact_path, &bytes)?;
        builder.add_artifact(&artifact_path, &bytes);
    }

    let custody_path = output_dir.join(format!("{safe_stem}.custody.json"));
    check_no_symlink_components(&custody_path)?;
    builder.write_to(&custody_path)
}

pub fn write_single_report_with_custody(
    data: &TableData,
    out_path: &Path,
    format: ExportFormat,
    custody_path: Option<&Path>,
    opts: &ReportOptions,
) -> Result<CustodyManifest, ReportError> {
    let bytes = render_report(data, format, opts)?;
    write_bytes_atomic_no_symlink(out_path, &bytes)?;

    let (tool_id, tool_version) = if opts.enforce_r4_redaction {
        (
            sanitize_string_r4(&data.schema.tool_id),
            sanitize_string_r4(&opts.export.tool_version),
        )
    } else {
        (data.schema.tool_id.clone(), opts.export.tool_version.clone())
    };
    let mut builder = CustodyManifestBuilder::new(tool_id, tool_version);
    builder.add_artifact(out_path, &bytes);

    if let Some(cpath) = custody_path {
        builder.write_to(cpath)
    } else {
        Ok(builder.build())
    }
}

pub fn verify_custody_manifest(manifest: &CustodyManifest) -> Result<(), ReportError> {
    if manifest.artifact_count != manifest.leaves.len() {
        return Err(ReportError::CustodyVerificationFailed(format!(
            "artifact_count {} does not match leaves length {}",
            manifest.artifact_count,
            manifest.leaves.len()
        )));
    }

    let mut total_bytes = 0u64;
    let mut sha256_leaves = Vec::with_capacity(manifest.leaves.len());
    let mut sha512_leaves = Vec::with_capacity(manifest.leaves.len());

    for (expected_idx, leaf) in manifest.leaves.iter().enumerate() {
        if leaf.index != expected_idx {
            return Err(ReportError::CustodyVerificationFailed(format!(
                "leaf index {} out of order (expected {expected_idx})",
                leaf.index
            )));
        }
        let path = Path::new(&leaf.path);
        check_no_symlink_components(path)
            .map_err(|e| ReportError::CustodyVerificationFailed(format!("unsafe leaf path '{}': {e}", leaf.path)))?;
        let bytes = net2rust_core::read_regular_file_bounded(path, MAX_CUSTODY_ARTIFACT_BYTES, "custody leaf")
            .map_err(|e| ReportError::CustodyVerificationFailed(format!("failed to read leaf '{}': {e}", leaf.path)))?;
        let actual_size = bytes.len() as u64;
        if actual_size != leaf.size_bytes {
            return Err(ReportError::CustodyVerificationFailed(format!(
                "size mismatch for '{}': expected {} bytes, got {actual_size}",
                leaf.path, leaf.size_bytes
            )));
        }
        let actual_sha256 = sha256_hex(&bytes);
        if actual_sha256 != leaf.sha256 {
            return Err(ReportError::CustodyVerificationFailed(format!(
                "SHA-256 mismatch for '{}': expected {}, got {actual_sha256}",
                leaf.path, leaf.sha256
            )));
        }
        let actual_sha512 = sha512_hex(&bytes);
        if actual_sha512 != leaf.sha512 {
            return Err(ReportError::CustodyVerificationFailed(format!(
                "SHA-512 mismatch for '{}': expected {}, got {actual_sha512}",
                leaf.path, leaf.sha512
            )));
        }
        total_bytes = total_bytes.saturating_add(actual_size);
        sha256_leaves.push(actual_sha256);
        sha512_leaves.push(actual_sha512);
    }

    if total_bytes != manifest.total_bytes {
        return Err(ReportError::CustodyVerificationFailed(format!(
            "total_bytes mismatch: expected {}, got {total_bytes}",
            manifest.total_bytes
        )));
    }

    let expected_root_256 = compute_merkle_root_sha256(&sha256_leaves);
    if expected_root_256 != manifest.merkle_root_sha256 {
        return Err(ReportError::CustodyVerificationFailed(format!(
            "SHA-256 Merkle root mismatch: expected {}, got {expected_root_256}",
            manifest.merkle_root_sha256
        )));
    }

    let expected_root_512 = compute_merkle_root_sha512(&sha512_leaves);
    if expected_root_512 != manifest.merkle_root_sha512 {
        return Err(ReportError::CustodyVerificationFailed(format!(
            "SHA-512 Merkle root mismatch: expected {}, got {expected_root_512}",
            manifest.merkle_root_sha512
        )));
    }

    Ok(())
}

pub fn verify_custody_manifest_file(path: &Path) -> Result<CustodyManifest, ReportError> {
    check_no_symlink_components(path)?;
    let raw = net2rust_core::read_regular_file_bounded(path, MAX_CUSTODY_MANIFEST_BYTES, "custody manifest")?;
    let manifest: CustodyManifest = serde_json::from_slice(&raw)?;
    verify_custody_manifest(&manifest)?;
    Ok(manifest)
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn validate_base_stem_rejects_traversal_and_unsafe_names() {
        for bad in [
            "",
            "   ",
            ".",
            "..",
            "../escape",
            "a/b",
            r"a\b",
            "C:foo",
            "CON",
            "bad\0stem",
        ] {
            assert!(validate_base_stem(bad).is_err(), "expected rejection for {bad:?}");
        }
        assert_eq!(validate_base_stem("net_report_01").unwrap(), "net_report_01");
    }
}
