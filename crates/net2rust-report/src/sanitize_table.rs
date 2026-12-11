//! Table, JSON value, and HTTP header R4 sanitization entrypoints.

use guap_table::{CellValue, TableData};
use net2rust_core::sanitize_http_header;
use serde_json::Value;

use super::*;

pub(crate) fn sanitize_string_r4_inner(s: &str, depth: usize) -> String {
    sanitize_string_r4_inner_with_origin(s, depth, false)
}

pub(crate) fn sanitize_string_r4_inner_with_origin(s: &str, depth: usize, from_json_value: bool) -> String {
    let trimmed = s.trim();
    if depth < MAX_NESTED_JSON_DEPTH
        && trimmed.starts_with('"')
        && trimmed.ends_with('"')
        && let Ok(inner) = serde_json::from_str::<String>(trimmed)
    {
        let sanitized_inner = sanitize_string_r4_inner_with_origin(&inner, depth + 1, true);
        if sanitized_inner != inner
            && let Ok(re_encoded) = serde_json::to_string(&sanitized_inner)
        {
            return re_encoded;
        }
        return s.to_string();
    }

    if depth < MAX_NESTED_JSON_DEPTH
        && ((trimmed.starts_with('{') && trimmed.ends_with('}'))
            || (trimmed.starts_with('[') && trimmed.ends_with(']')))
        && let Ok(mut val) = serde_json::from_str::<Value>(trimmed)
    {
        let before = val.clone();
        sanitize_json_value_r4_inner(&mut val, depth + 1);
        if val != before
            && let Ok(serialized) = serde_json::to_string(&val)
        {
            if s.len() == trimmed.len() {
                return serialized;
            }
            let lead_len = s.len() - s.trim_start().len();
            let trail_start = s.trim_end().len();
            return format!("{}{serialized}{}", &s[..lead_len], &s[trail_start..]);
        }
        return s.to_string();
    }

    let (masked, marker_prefix, replacements) = sanitize_json_substrings_and_mask(s, depth, from_json_value);
    let raw_clean = if contains_keymaterial_word(&masked) {
        let lower_prefix = marker_prefix.to_ascii_lowercase();
        let prefix_opt = (!lower_prefix.is_empty()).then_some(lower_prefix.as_bytes());
        sanitize_escaped_keymaterial_in_str_with_marker_and_origin(&masked, prefix_opt, from_json_value)
    } else {
        masked
    };
    let mut restored = restore_json_placeholders(&raw_clean, &marker_prefix, &replacements);
    if depth < MAX_NESTED_JSON_DEPTH
        && contains_keymaterial_word(&restored)
        && is_html_document_or_fragment(restored.as_bytes())
        && verify_html_with_embedded_json_with_origin(restored.as_bytes(), depth, from_json_value).is_err()
    {
        if mask_html_tags_for_json_scan_with_options(restored.as_bytes(), false).1 {
            let (masked_sp, prefix_sp, reps_sp) = sanitize_json_substrings_and_mask(&restored, depth, from_json_value);
            let raw_sp = if contains_keymaterial_word(&masked_sp) {
                let lower_prefix = prefix_sp.to_ascii_lowercase();
                let prefix_opt = (!lower_prefix.is_empty()).then_some(lower_prefix.as_bytes());
                sanitize_escaped_keymaterial_in_str_with_options(&masked_sp, prefix_opt, from_json_value, true)
            } else {
                masked_sp
            };
            restored = restore_json_placeholders(&raw_sp, &prefix_sp, &reps_sp);
            if verify_html_with_embedded_json_with_origin(restored.as_bytes(), depth, from_json_value).is_ok() {
                return restored;
            }
        }
        return sanitize_html_fragment_r4_with_origin(&restored, depth + 1, from_json_value);
    }
    restored
}

pub(crate) fn sanitize_string_r4(s: &str) -> String {
    sanitize_string_r4_inner(s, 0)
}

pub(crate) fn is_sensitive_header_key(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(lower.as_str(), "cookie" | "set-cookie" | "set-cookie2")
        || sanitize_http_header(name, "__r4_probe__") != "__r4_probe__"
}

pub(crate) fn sanitize_single_header_line(line: &str, depth: usize) -> String {
    if let Some((name, raw_val)) = line.split_once(':') {
        let trimmed_name = name.trim();
        let trimmed_val = raw_val.trim_start();
        let sanitized_val = sanitize_http_header(trimmed_name, trimmed_val);
        let updated = if sanitized_val != trimmed_val {
            format!("{trimmed_name}: {sanitized_val}")
        } else {
            line.to_string()
        };
        sanitize_string_r4_inner(&updated, depth)
    } else {
        sanitize_string_r4_inner(line, depth)
    }
}

pub(crate) fn sanitize_header_line_or_block(raw: &str, depth: usize) -> String {
    if raw.contains('\n') {
        raw.split('\n')
            .map(|segment| {
                if let Some(stripped) = segment.strip_suffix('\r') {
                    format!("{}\r", sanitize_single_header_line(stripped, depth))
                } else {
                    sanitize_single_header_line(segment, depth)
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    } else {
        sanitize_single_header_line(raw, depth)
    }
}

pub(crate) fn sanitize_header_entry_value(header_name: &str, header_val: &mut Value, depth: usize) {
    match header_val {
        Value::String(s) => {
            *s = sanitize_http_header(header_name, s);
            *s = sanitize_string_r4_inner(s, depth);
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                sanitize_header_entry_value(header_name, item, depth);
            }
        }
        Value::Object(map) => {
            let parent_sensitive = is_sensitive_header_key(header_name);
            for (k, v) in map.iter_mut() {
                if parent_sensitive && !is_sensitive_header_key(k) {
                    sanitize_header_entry_value(header_name, v, depth);
                } else {
                    sanitize_header_entry_value(k, v, depth);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn find_header_name_field(obj: &serde_json::Map<String, Value>) -> Option<(String, String)> {
    for key_alias in ["name", "key", "header", "header_name", "field"] {
        if let Some((k, v)) = obj
            .iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(key_alias) && v.as_str().is_some())
        {
            return Some((k.clone(), v.as_str().unwrap_or_default().to_string()));
        }
    }
    None
}

pub(crate) fn sanitize_header_descriptor_object(
    obj: &mut serde_json::Map<String, Value>,
    name_key: &str,
    hdr_name: &str,
    depth: usize,
) {
    for (k, v) in obj.iter_mut() {
        if k == name_key {
            if let Value::String(s) = v {
                *s = sanitize_string_r4_inner(s, depth);
            }
        } else if is_sensitive_header_key(k) {
            sanitize_header_entry_value(k, v, depth);
        } else {
            sanitize_header_entry_value(hdr_name, v, depth);
        }
    }
}

pub(crate) fn sanitize_headers_value(val: &mut Value, depth: usize) {
    match val {
        Value::String(line) => {
            *line = sanitize_header_line_or_block(line, depth);
        }
        Value::Object(map) => {
            if let Some((name_key, hdr_name)) = find_header_name_field(map) {
                sanitize_header_descriptor_object(map, &name_key, &hdr_name, depth);
            } else {
                for (header_name, header_val) in map.iter_mut() {
                    if !is_sensitive_header_key(header_name) && matches!(header_val, Value::Array(_) | Value::Object(_))
                    {
                        sanitize_headers_value(header_val, depth);
                    } else {
                        sanitize_header_entry_value(header_name, header_val, depth);
                    }
                }
            }
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                match item {
                    Value::String(line) => {
                        *line = sanitize_header_line_or_block(line, depth);
                    }
                    Value::Object(obj) => {
                        if let Some((name_key, hdr_name)) = find_header_name_field(obj) {
                            sanitize_header_descriptor_object(obj, &name_key, &hdr_name, depth);
                        } else {
                            for (k, v) in obj.iter_mut() {
                                if !is_sensitive_header_key(k) && matches!(v, Value::Array(_) | Value::Object(_)) {
                                    sanitize_headers_value(v, depth);
                                } else {
                                    sanitize_header_entry_value(k, v, depth);
                                }
                            }
                        }
                    }
                    Value::Array(pair) if pair.len() >= 2 => {
                        let name = pair[0].as_str().map(str::to_string);
                        if let Some(hdr_name) = name
                            && !hdr_name.contains(':')
                        {
                            pair[0] = Value::String(sanitize_string_r4_inner(&hdr_name, depth));
                            for elem in &mut pair[1..] {
                                if !is_sensitive_header_key(&hdr_name)
                                    && matches!(elem, Value::Array(_) | Value::Object(_))
                                {
                                    sanitize_headers_value(elem, depth);
                                } else {
                                    sanitize_header_entry_value(&hdr_name, elem, depth);
                                }
                            }
                        } else {
                            sanitize_headers_value(item, depth);
                        }
                    }
                    other => sanitize_headers_value(other, depth),
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn is_headers_container_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    lower == "header"
        || lower == "headers"
        || lower.ends_with("header")
        || lower.ends_with("headers")
        || lower.starts_with("header_")
        || lower.starts_with("headers_")
        || lower.starts_with("header-")
        || lower.starts_with("headers-")
}

pub(crate) fn sanitize_json_value_r4_inner(val: &mut Value, depth: usize) {
    match val {
        Value::String(s) => {
            *s = sanitize_string_r4_inner_with_origin(s, depth, true);
        }
        Value::Array(items) => {
            for item in items.iter_mut() {
                sanitize_json_value_r4_inner(item, depth);
            }
        }
        Value::Object(map) => {
            let mut has_km_key = false;
            for (k, v) in map.iter_mut() {
                if is_headers_container_key(k) {
                    sanitize_headers_value(v, depth);
                } else {
                    sanitize_header_entry_value(k, v, depth);
                }
                sanitize_json_value_r4_inner(v, depth);
                if contains_keymaterial_word(k) {
                    has_km_key = true;
                }
            }
            if has_km_key {
                let old_map = std::mem::take(map);
                for (k, v) in old_map {
                    let new_k = if contains_keymaterial_word(&k) {
                        sanitize_string_r4_inner_with_origin(&k, depth, true)
                    } else {
                        k
                    };
                    map.insert(new_k, v);
                }
            }
        }
        _ => {}
    }
}

pub(crate) fn sanitize_json_value_r4(val: &mut Value) {
    sanitize_json_value_r4_inner(val, 0);
}

pub(crate) fn sanitize_export_options(opts: &ExportOptions) -> ExportOptions {
    let mut clean = opts.clone();
    clean.title_override = clean.title_override.as_deref().map(sanitize_string_r4);
    clean.tool_version = sanitize_string_r4(&clean.tool_version);
    clean
}

pub fn sanitize_table_for_report(data: &TableData) -> TableData {
    let mut sanitized = data.clone();
    sanitized.schema.title = sanitize_string_r4(&sanitized.schema.title);
    sanitized.schema.tool_id = sanitize_string_r4(&sanitized.schema.tool_id);
    for col in &mut sanitized.schema.columns {
        col.id = sanitize_string_r4(&col.id);
        col.label = sanitize_string_r4(&col.label);
    }
    for row in &mut sanitized.rows {
        for cell in &mut row.cells {
            if let CellValue::Text(text) = cell {
                *text = sanitize_string_r4(text);
            }
        }
        if let Some(detail) = &mut row.detail_json {
            sanitize_json_value_r4(detail);
        }
        if let Some(raw) = &mut row.raw_bytes {
            let lossy = String::from_utf8_lossy(raw);
            if contains_keymaterial_word(&lossy) {
                *raw = sanitize_string_r4(&lossy).into_bytes();
            }
        }
    }
    sanitized
}
