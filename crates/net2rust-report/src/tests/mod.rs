//! Unit and R4 regression test suite for `net2rust-report`.

use std::fs;
use std::path::Path;

use guap_table::{CellValue, TableData};
use serde_json::Value;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use guap_table::{ColumnDef, ColumnType, Row, TableSchema};
use serde_json::json;

use super::*;

static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(super) struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    pub(super) fn new(prefix: &str) -> Self {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = std::env::temp_dir().join(format!("net2rust_report_{prefix}_{pid}_{seq}"));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

pub(super) fn sample_table_data() -> TableData {
    let schema = TableSchema::new(
        "sockets.ports",
        "Active TCP/UDP Sockets",
        vec![
            ColumnDef::new("process", "Process", ColumnType::Text),
            ColumnDef::new("port", "Local Port", ColumnType::Uint),
            ColumnDef::new("note", "Note", ColumnType::Text),
        ],
    );
    let rows = vec![
        Row::new(
            1,
            vec![
                CellValue::Text("svchost.exe".to_string()),
                CellValue::Uint(443),
                CellValue::Text("=CMD|'/C calc'!A0".to_string()),
            ],
        ),
        Row::new(
            2,
            vec![
                CellValue::Text("edge.exe".to_string()),
                CellValue::Uint(8080),
                CellValue::Text("<script>alert(1)</script>".to_string()),
            ],
        ),
    ];
    TableData {
        schema,
        rows,
        total_rows: 2,
    }
}

pub(super) const ALL_SEVEN_FORMATS: [ExportFormat; 7] = [
    ExportFormat::Csv,
    ExportFormat::Tsv,
    ExportFormat::Json,
    ExportFormat::Jsonl,
    ExportFormat::Html,
    ExportFormat::HtmlVertical,
    ExportFormat::Markdown,
];

pub(super) fn single_cell_table(cell: &str) -> TableData {
    TableData {
        schema: TableSchema::new(
            "capture.http",
            "HTTP",
            vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
        ),
        rows: vec![Row::new(1, vec![CellValue::Text(cell.to_string())])],
        total_rows: 1,
    }
}

pub(super) fn contains_redacted_marker(out: &str, fmt: ExportFormat) -> bool {
    if fmt == ExportFormat::Markdown {
        out.contains(r"\[REDACTED\]")
    } else {
        out.contains("[REDACTED]")
    }
}

pub(super) fn contains_any_redacted_marker(out: &str, fmt: ExportFormat) -> bool {
    if fmt == ExportFormat::Markdown {
        out.contains("[REDACTED]") || out.contains(r"\[REDACTED\]")
    } else {
        out.contains("[REDACTED]")
    }
}

mod core_formats;
mod escaping_and_quotes;
mod remediation_early;
mod remediation_mid;
mod remediation_recent;
