#![forbid(unsafe_code)]

//! Structured report rendering, R4 defense-in-depth sanitization, and
//! SHA-256/SHA-512 Merkle chain-of-custody manifests for `net2rust`.

use thiserror::Error;

mod csv_context;
mod custody;
mod html_encoded;
mod json_memo;
mod json_scan;
mod sanitize_html;
mod sanitize_table;
mod tag_close;
mod tag_scanner;
mod tag_tokens;
mod verify_bytes;
mod verify_formats;
mod verify_html;

#[cfg(test)]
mod tests;

pub use custody::{
    CustodyManifestBuilder, export_table_formats, format_file_extension, render_report, verify_custody_manifest,
    verify_custody_manifest_file, write_bytes_atomic_no_symlink, write_single_report_with_custody,
};
pub use guap_export::{
    CustodyLeaf, CustodyManifest, ExportError, ExportFormat, ExportOptions, build_custody_manifest,
    compute_merkle_root_sha256, compute_merkle_root_sha512, encode_hex_lower, export_table, sha256_hex, sha512_hex,
    write_custody_manifest_json, write_table_export,
};
pub use sanitize_table::sanitize_table_for_report;
pub use verify_formats::assert_r4_clean_bytes;

pub(crate) use csv_context::*;
pub(crate) use html_encoded::*;
pub(crate) use json_memo::*;
pub(crate) use json_scan::*;
pub(crate) use sanitize_html::*;
pub(crate) use sanitize_table::*;
pub(crate) use tag_close::*;
pub(crate) use tag_scanner::*;
pub(crate) use tag_tokens::*;
pub(crate) use verify_bytes::*;
pub(crate) use verify_formats::*;
pub(crate) use verify_html::*;

#[derive(Debug, Error)]
pub enum ReportError {
    #[error("export failed: {0}")]
    Export(#[from] ExportError),

    #[error("table error: {0}")]
    Table(#[from] guap_table::TableError),

    #[error("network diagnostic error: {0}")]
    Net(#[from] net2rust_core::NetError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("invalid argument: {0}")]
    InvalidArgument(String),

    #[error("custody verification failed: {0}")]
    CustodyVerificationFailed(String),
}

pub fn default_export_options() -> ExportOptions {
    ExportOptions {
        include_header: true,
        neutralize_formulas: true,
        include_detail_json: false,
        pretty_json: true,
        title_override: None,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportOptions {
    pub export: ExportOptions,
    pub enforce_r4_redaction: bool,
}

impl Default for ReportOptions {
    fn default() -> Self {
        Self {
            export: default_export_options(),
            enforce_r4_redaction: true,
        }
    }
}

pub(crate) const MAX_NESTED_JSON_DEPTH: usize = 8;
