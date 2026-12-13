//! Format-aware R4 verification for JSON, CSV, TSV, HTML, and Markdown exports.

use serde_json::Value;

use super::*;

pub fn assert_r4_clean_bytes(bytes: &[u8]) -> Result<(), ReportError> {
    let trimmed = bytes.trim_ascii();
    if (trimmed.starts_with(b"{") || trimmed.starts_with(b"["))
        && let Ok(val) = serde_json::from_slice::<Value>(trimmed)
    {
        return assert_r4_clean_json_value(&val);
    }
    if is_html_document_or_fragment(bytes) {
        verify_html_with_embedded_json(bytes, 0)
    } else {
        assert_r4_clean_bytes_internal(bytes, true, true, true)
    }
}

pub(crate) fn assert_r4_clean_json_value_inner(val: &Value, depth: usize) -> Result<(), ReportError> {
    assert_r4_clean_json_value_inner_with_html(val, depth, true)
}

pub(crate) fn assert_r4_clean_json_string_value(s: &str, depth: usize, allow_html: bool) -> Result<(), ReportError> {
    if depth < MAX_NESTED_JSON_DEPTH {
        let trimmed = s.trim();
        if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
            && let Ok(nested) = serde_json::from_str::<Value>(trimmed)
        {
            return assert_r4_clean_json_value_inner_with_html(&nested, depth + 1, allow_html);
        }
    }
    if allow_html && is_html_document_or_fragment(s.as_bytes()) {
        if depth < MAX_NESTED_JSON_DEPTH {
            return verify_html_with_embedded_json_with_origin(s.as_bytes(), depth + 1, false);
        }
        let masked_html = mask_html_tags_for_json_scan(s.as_bytes());
        return assert_r4_clean_decoded_cell_inner_with_options(&masked_html, depth, false, false, false);
    }
    let s_for_scan = s;
    let bytes = s_for_scan.as_bytes();
    let allow_csv = (bytes.contains(&b'\n') || bytes.contains(&b'\r')) && bytes.contains(&b'"') && {
        let lower_s = to_ascii_lowercase_vec(bytes);
        is_inline_prefixed_rfc4180_csv(bytes, &lower_s)
    };
    if depth < MAX_NESTED_JSON_DEPTH && (s_for_scan.contains('{') || s_for_scan.contains('[')) {
        let mut open_km_ranges_opt: Option<Vec<(usize, usize)>> = None;
        let mut mask_spans = Vec::new();
        let mut idx = 0usize;
        let mut too_deep_openers: Option<Vec<bool>> = None;
        while idx < bytes.len() {
            if matches!(bytes[idx], b'{' | b'[') && starts_raw_json_container(bytes, idx) {
                if too_deep_openers.as_ref().is_some_and(|td| td[idx]) {
                    idx += 1;
                    continue;
                }
                let mut stream = serde_json::Deserializer::from_str(&s_for_scan[idx..]).into_iter::<Value>();
                match stream.next() {
                    Some(Ok(nested)) => {
                        let consumed = stream.byte_offset();
                        if consumed > 0 && idx + consumed <= bytes.len() {
                            assert_r4_clean_json_value_inner_with_html(&nested, depth + 1, allow_html)?;
                            let span = &bytes[idx..idx + consumed];
                            let keep_unmasked = json_span_has_quote_parity_hazard(span) && {
                                let open_km_ranges = open_km_ranges_opt
                                    .get_or_insert_with(|| compute_open_keymaterial_tag_ranges(bytes, true));
                                pos_in_sorted_ranges(open_km_ranges, idx) || raw_json_span_has_u0027_apos_km_leak(span)
                            };
                            if !keep_unmasked {
                                mask_spans.push((idx, idx + consumed));
                            }
                            idx += consumed;
                            continue;
                        }
                    }
                    Some(Err(ref e)) if is_serde_json_recursion_limit_err(e) => {
                        if let Some(next_idx) = skip_excess_json_openers(bytes, idx) {
                            idx = next_idx;
                            continue;
                        }
                        let td = too_deep_openers.get_or_insert_with(|| compute_too_deep_json_openers(bytes, idx));
                        if td[idx] {
                            idx += 1;
                            continue;
                        }
                    }
                    _ => {}
                }
            }
            idx += 1;
        }
        let mut masked_buf: Option<Vec<u8>> = None;
        if !mask_spans.is_empty() {
            let buf = masked_buf.get_or_insert_with(|| bytes.to_vec());
            for (ms, me) in mask_spans {
                mask_json_span_preserving_delims(buf, ms, me);
            }
        }
        let check_bytes = masked_buf.as_deref().unwrap_or(bytes);
        let trimmed_check = check_bytes.trim_ascii();
        if allow_csv
            || check_bytes.contains(&b'{')
            || check_bytes.contains(&b'[')
            || (trimmed_check.starts_with(b"\"") && trimmed_check.ends_with(b"\""))
        {
            return assert_r4_clean_bytes_with_options(
                check_bytes,
                allow_csv,
                true,
                false,
                depth + 1,
                false,
                true,
                allow_csv,
                true,
            );
        }
        return assert_r4_clean_bytes_with_depth_and_origin(check_bytes, false, false, false, depth, false, true);
    }
    let trimmed = s_for_scan.trim();
    if allow_csv
        || s_for_scan.contains('{')
        || s_for_scan.contains('[')
        || (trimmed.starts_with('"') && trimmed.ends_with('"'))
    {
        assert_r4_clean_bytes_with_depth_and_origin(s_for_scan.as_bytes(), allow_csv, true, false, depth, false, true)
    } else {
        assert_r4_clean_bytes_with_depth_and_origin(s_for_scan.as_bytes(), false, false, false, depth, false, true)
    }
}

pub(crate) fn assert_r4_clean_json_value_inner_with_html(
    val: &Value,
    depth: usize,
    allow_html: bool,
) -> Result<(), ReportError> {
    match val {
        Value::String(s) => assert_r4_clean_json_string_value(s, depth, allow_html),
        Value::Array(items) => {
            for item in items {
                assert_r4_clean_json_value_inner_with_html(item, depth, allow_html)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                assert_r4_clean_json_string_value(k, depth, allow_html)?;
                assert_r4_clean_json_value_inner_with_html(v, depth, allow_html)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

pub(crate) fn assert_r4_clean_json_value(val: &Value) -> Result<(), ReportError> {
    assert_r4_clean_json_value_inner(val, 0)
}

pub(crate) fn assert_r4_clean_decoded_cell_inner_with_origin(
    cell: &[u8],
    depth: usize,
    allow_html: bool,
    from_json_value: bool,
) -> Result<(), ReportError> {
    assert_r4_clean_decoded_cell_inner_with_options(cell, depth, allow_html, from_json_value, true)
}

pub(crate) fn assert_r4_clean_decoded_cell_inner_with_options(
    cell: &[u8],
    depth: usize,
    allow_html: bool,
    from_json_value: bool,
    run_html_pass: bool,
) -> Result<(), ReportError> {
    if depth < MAX_NESTED_JSON_DEPTH {
        let trimmed = cell.trim_ascii();
        if (trimmed.starts_with(b"{") || trimmed.starts_with(b"[") || trimmed.starts_with(b"\""))
            && let Ok(val) = serde_json::from_slice::<Value>(trimmed)
        {
            return assert_r4_clean_json_value_inner_with_html(&val, depth + 1, allow_html);
        }
    }
    if allow_html && is_html_document_or_fragment(cell) {
        if depth < MAX_NESTED_JSON_DEPTH {
            return verify_html_with_embedded_json_with_origin(cell, depth + 1, from_json_value);
        }
        let masked_html = mask_html_tags_for_json_scan(cell);
        return assert_r4_clean_decoded_cell_inner_with_options(&masked_html, depth, false, from_json_value, false);
    }
    let allow_csv = (cell.contains(&b'\n') || cell.contains(&b'\r')) && cell.contains(&b'"') && {
        let lower_cell = to_ascii_lowercase_vec(cell);
        is_inline_prefixed_rfc4180_csv(cell, &lower_cell)
    };
    let trimmed = cell.trim_ascii();
    if allow_csv
        || cell.contains(&b'{')
        || cell.contains(&b'[')
        || (trimmed.starts_with(b"\"") && trimmed.ends_with(b"\""))
    {
        assert_r4_clean_bytes_with_options(
            cell,
            allow_csv,
            true,
            false,
            depth,
            false,
            from_json_value,
            true,
            run_html_pass,
        )
    } else {
        assert_r4_clean_bytes_with_options(
            cell,
            false,
            false,
            false,
            depth,
            false,
            from_json_value,
            true,
            run_html_pass,
        )
    }
}

pub(crate) fn assert_r4_clean_decoded_cell_inner(
    cell: &[u8],
    depth: usize,
    allow_html: bool,
) -> Result<(), ReportError> {
    assert_r4_clean_decoded_cell_inner_with_origin(cell, depth, allow_html, false)
}

pub(crate) fn assert_r4_clean_decoded_cell_with_depth(cell: &[u8], depth: usize) -> Result<(), ReportError> {
    assert_r4_clean_decoded_cell_inner(cell, depth, true)
}

pub(crate) fn assert_r4_clean_decoded_cell(cell: &[u8]) -> Result<(), ReportError> {
    assert_r4_clean_decoded_cell_with_depth(cell, 0)
}

pub(crate) fn parse_rfc4180_csv_fields(bytes: &[u8]) -> Result<Vec<Vec<u8>>, ReportError> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }

    let mut fields = Vec::new();
    let mut current = Vec::new();
    let mut i = 0usize;
    let mut at_field_start = true;
    let mut in_quotes = false;

    while i < bytes.len() {
        if in_quotes {
            if bytes[i] == b'"' {
                if bytes.get(i + 1) == Some(&b'"') {
                    current.push(b'"');
                    i += 2;
                } else {
                    match bytes.get(i + 1).copied() {
                        None => {
                            in_quotes = false;
                            i += 1;
                        }
                        Some(b',') => {
                            in_quotes = false;
                            fields.push(std::mem::take(&mut current));
                            i += 2;
                            at_field_start = true;
                        }
                        Some(b'\r') => {
                            in_quotes = false;
                            fields.push(std::mem::take(&mut current));
                            i += if bytes.get(i + 2) == Some(&b'\n') { 3 } else { 2 };
                            at_field_start = true;
                        }
                        Some(b'\n') => {
                            in_quotes = false;
                            fields.push(std::mem::take(&mut current));
                            i += 2;
                            at_field_start = true;
                        }
                        Some(_) => {
                            return Err(ReportError::CustodyVerificationFailed(
                                "R4 violation: invalid CSV quote sequence in exported bytes".to_string(),
                            ));
                        }
                    }
                }
            } else {
                current.push(bytes[i]);
                i += 1;
            }
        } else if at_field_start && bytes[i] == b'"' {
            in_quotes = true;
            at_field_start = false;
            i += 1;
        } else if bytes[i] == b',' {
            fields.push(std::mem::take(&mut current));
            i += 1;
            at_field_start = true;
        } else if bytes[i] == b'\r' {
            fields.push(std::mem::take(&mut current));
            i += if bytes.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
            at_field_start = true;
        } else if bytes[i] == b'\n' {
            fields.push(std::mem::take(&mut current));
            i += 1;
            at_field_start = true;
        } else {
            current.push(bytes[i]);
            i += 1;
            at_field_start = false;
        }
    }

    if in_quotes {
        return Err(ReportError::CustodyVerificationFailed(
            "R4 violation: unclosed CSV quote detected in exported bytes".to_string(),
        ));
    }

    if !current.is_empty() || !at_field_start {
        fields.push(current);
    }

    Ok(fields)
}

pub(crate) fn unescape_markdown_bs_and_pipe(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' {
            if let Some(&next) = raw.get(i + 1)
                && matches!(next, b'\\' | b'|')
            {
                out.push(next);
                i += 2;
                continue;
            }
            out.push(b'\\');
            i += 1;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

#[inline]
pub(crate) fn contains_ascii_case_insensitive(haystack: &[u8], lower_needle: &[u8]) -> bool {
    let nlen = lower_needle.len();
    if haystack.len() < nlen {
        return false;
    }
    if nlen == 0 {
        return true;
    }
    let first_lo = lower_needle[0].to_ascii_lowercase();
    let first_hi = first_lo.to_ascii_uppercase();
    let limit = haystack.len() - nlen;
    let mut i = 0usize;
    while i <= limit {
        let b = haystack[i];
        if (b == first_lo || b == first_hi) && haystack[i..i + nlen].eq_ignore_ascii_case(lower_needle) {
            return true;
        }
        i += 1;
    }
    false
}

pub(crate) fn ends_with_gt_redacted(before_close: &[u8]) -> bool {
    let trimmed = before_close.trim_ascii_end();
    let Some(before_redacted) = trimmed.strip_suffix(b"[redacted]") else {
        return false;
    };
    let prefix = before_redacted.trim_ascii_end();
    if prefix.ends_with(b">") {
        return true;
    }
    if prefix.len() >= 4 && prefix[prefix.len() - 4..].eq_ignore_ascii_case(b"&gt;") {
        return true;
    }
    if prefix.len() >= 4 && prefix[prefix.len() - 1] == b';' {
        let search_start = prefix.len().saturating_sub(12);
        if let Some(rel_amp) = prefix[search_start..].iter().rposition(|&b| b == b'&') {
            let start = search_start + rel_amp;
            if let Some(len) = match_html_gt_entity(&prefix[start..])
                && start + len == prefix.len()
            {
                return true;
            }
        }
    }
    if prefix.len() >= 6 && prefix[prefix.len() - 5..].eq_ignore_ascii_case(b"u003e") {
        let bs = count_preceding_backslashes(prefix, 0, prefix.len() - 5);
        if bs % 2 == 1 || bs % 4 == 2 {
            return true;
        }
    }
    false
}

pub(crate) fn slice_contains_closing_keymaterial_tag(lower: &[u8], allow_double_bs: bool) -> Option<(usize, usize)> {
    let mut pos = 0usize;
    while let Some(km_pos) = find_ascii_bytes(lower, pos, b"keymaterial") {
        let close_start = ends_with_close_tag_prefix(lower, 0, km_pos, allow_double_bs)
            .or_else(|| ends_with_html_close_prefix_with_json(lower, 0, km_pos, allow_double_bs))
            .or_else(|| {
                if km_pos >= 3 && lower[km_pos - 1] == b':' {
                    let mut prefix_start = km_pos - 1;
                    while prefix_start > 0 && is_xml_ncname_char(lower[prefix_start - 1]) {
                        if prefix_start < km_pos - 1
                            && (ends_with_close_tag_prefix(lower, 0, prefix_start, allow_double_bs).is_some()
                                || ends_with_html_close_prefix_with_json(lower, 0, prefix_start, allow_double_bs)
                                    .is_some())
                        {
                            break;
                        }
                        prefix_start -= 1;
                    }
                    if prefix_start < km_pos - 1 {
                        ends_with_close_tag_prefix(lower, 0, prefix_start, allow_double_bs)
                            .or_else(|| ends_with_html_close_prefix_with_json(lower, 0, prefix_start, allow_double_bs))
                    } else {
                        None
                    }
                } else {
                    None
                }
            });
        if let Some(cs) = close_start {
            let mut end = km_pos + "keymaterial".len();
            loop {
                if end < lower.len() && lower[end].is_ascii_whitespace() {
                    end += 1;
                } else if lower[end..].starts_with(b"<br>") {
                    end += 4;
                } else if let Some(br_len) = match_html_br_entity(&lower[end..]) {
                    end += br_len;
                } else if let Some(skip) = starts_with_escaped_ws(&lower[end..], allow_double_bs) {
                    end += skip;
                } else if let Some((b' ' | b'\t' | b'\r' | b'\n', skip)) =
                    match_json_u00_char(&lower[end..], allow_double_bs)
                {
                    end += skip;
                } else {
                    break;
                }
            }
            if let Some(gt_len) = match_html_gt_entity(&lower[end..]) {
                end += gt_len;
            } else if end < lower.len() && lower[end] == b'>' {
                end += 1;
            } else if let Some((b'>', skip)) = match_json_u00_char(&lower[end..], allow_double_bs) {
                end += skip;
            }
            return Some((cs, end));
        }
        pos = km_pos + "keymaterial".len();
    }
    None
}

pub(crate) fn has_unredacted_inner_keymaterial_in_span_depth(
    lower: &[u8],
    span_start: usize,
    span_end: usize,
    allow_json_ctx: bool,
    outer_ctx: TagScanContext,
    depth: usize,
) -> bool {
    if depth >= 32 {
        return true;
    }
    let mut pos = span_start;
    while let Some(OpeningTagMatch {
        open_start,
        after_name,
        syntax,
        opened_with_u003c,
    }) = find_opening_keymaterial_tag(&lower[..span_end], pos, allow_json_ctx)
    {
        let inner_ctx = TagScanContext {
            in_double_escaped_json: outer_ctx.in_double_escaped_json
                || (outer_ctx.in_json_string && is_double_escaped_tag_open(lower, open_start)),
            opened_with_u003c,
            ..outer_ctx
        };
        let Some((_cs, open_end, is_self_closing)) =
            find_tag_close_quote_aware(&lower[..span_end], after_name, syntax, inner_ctx)
        else {
            return true;
        };
        if has_unredacted_inner_keymaterial_in_span_depth(
            lower,
            after_name,
            open_end,
            allow_json_ctx,
            inner_ctx,
            depth + 1,
        ) {
            return true;
        }
        if is_self_closing {
            pos = open_end;
            continue;
        }
        let Some((close_start, close_end)) =
            find_closing_keymaterial_tag(&lower[..span_end], open_end, syntax, inner_ctx.allow_double_bs)
        else {
            return true;
        };
        if lower[open_end..close_start].trim_ascii() != b"[redacted]" {
            return true;
        }
        pos = close_end;
    }
    false
}

pub(crate) fn has_unredacted_inner_keymaterial_in_span(
    lower: &[u8],
    span_start: usize,
    span_end: usize,
    allow_json_ctx: bool,
    outer_ctx: TagScanContext,
) -> bool {
    has_unredacted_inner_keymaterial_in_span_depth(lower, span_start, span_end, allow_json_ctx, outer_ctx, 0)
}

pub(crate) fn raw_string_has_unredacted_closing_keymaterial_tag(bytes: &[u8], allow_json_ctx: bool) -> bool {
    if !contains_ascii_case_insensitive(bytes, b"keymaterial") {
        return false;
    }
    let lower = to_ascii_lowercase_vec(bytes);
    let mut tracker = JsonContextTracker::with_markdown(false);
    let mut cursor = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];

    while let Some(OpeningTagMatch {
        open_start,
        after_name,
        syntax,
        opened_with_u003c,
    }) = find_opening_keymaterial_tag(&lower, cursor, allow_json_ctx)
    {
        let (in_json_string, in_markdown_json_string, in_markdown_table_line, in_nested_json_string, has_dbl_gap) =
            if allow_json_ctx {
                let (ij, imj, imt, inj) = tracker.advance_to(&lower, open_start);
                if is_double_escaped_tag_open(&lower, open_start) && !ij {
                    cursor = after_name;
                    continue;
                }
                let gap = ij && tracker.mark_double_escaped_gap(&lower, cursor, open_start);
                (ij, imj, imt, inj, gap)
            } else {
                (false, false, false, false, false)
            };
        let in_double_escaped_json = in_markdown_json_string
            || in_nested_json_string
            || has_dbl_gap
            || (in_json_string && is_double_escaped_tag_open(&lower, open_start));
        let ctx = TagScanContext {
            in_csv_field: false,
            in_json_string,
            in_markdown_json_string,
            in_markdown_table_line,
            in_double_escaped_json,
            in_nested_json_string,
            allow_double_bs: allow_json_ctx && in_json_string,
            opened_with_u003c,
            allow_tsv_tabs: false,
            in_decoded_u0022_json_ctx: false,
        };
        let Some((_cs, open_end, is_self_closing)) =
            find_tag_close_quote_aware_cached(&lower, after_name, syntax, ctx, &mut unredacted_close_cache)
        else {
            return true;
        };
        let mut seg_start = open_start;
        let mut search_from = after_name;
        while let Some((rel_cs, rel_end)) =
            slice_contains_closing_keymaterial_tag(&lower[search_from..open_end], ctx.allow_double_bs)
        {
            let cs = search_from + rel_cs;
            let close_end = search_from + rel_end;
            if !ends_with_gt_redacted(&lower[seg_start..cs]) {
                return true;
            }
            seg_start = close_end;
            search_from = close_end;
        }
        if has_unredacted_inner_keymaterial_in_span(&lower, after_name, open_end, allow_json_ctx, ctx) {
            return true;
        }
        if is_self_closing {
            cursor = open_end;
            continue;
        }
        let Some((close_start, close_end)) =
            find_closing_keymaterial_tag(&lower, open_end, syntax, ctx.allow_double_bs)
        else {
            return true;
        };
        if lower[open_end..close_start].trim_ascii() != b"[redacted]" {
            return true;
        }
        cursor = close_end;
    }

    false
}

pub(crate) fn has_unredacted_closing_keymaterial_tag_json(val: &Value, depth: usize) -> bool {
    match val {
        Value::String(s) => {
            if depth < MAX_NESTED_JSON_DEPTH {
                let trimmed = s.trim();
                if (trimmed.starts_with('{') || trimmed.starts_with('[') || trimmed.starts_with('"'))
                    && let Ok(nested) = serde_json::from_str::<Value>(trimmed)
                {
                    return has_unredacted_closing_keymaterial_tag_json(&nested, depth + 1);
                }
            }
            if depth < MAX_NESTED_JSON_DEPTH && (s.contains('{') || s.contains('[')) {
                return has_unredacted_closing_keymaterial_tag_with_depth(s.as_bytes(), depth + 1);
            }
            raw_string_has_unredacted_closing_keymaterial_tag(s.as_bytes(), false)
        }
        Value::Array(items) => items
            .iter()
            .any(|item| has_unredacted_closing_keymaterial_tag_json(item, depth)),
        Value::Object(map) => map.iter().any(|(k, v)| {
            has_unredacted_closing_keymaterial_tag_with_depth(k.as_bytes(), depth)
                || has_unredacted_closing_keymaterial_tag_json(v, depth)
        }),
        _ => false,
    }
}

pub(crate) fn has_unredacted_closing_keymaterial_tag_with_depth(bytes: &[u8], depth: usize) -> bool {
    if depth < MAX_NESTED_JSON_DEPTH {
        let trimmed = bytes.trim_ascii();
        if (trimmed.starts_with(b"{") || trimmed.starts_with(b"[") || trimmed.starts_with(b"\""))
            && let Ok(val) = serde_json::from_slice::<Value>(trimmed)
        {
            return has_unredacted_closing_keymaterial_tag_json(&val, depth + 1);
        }
    }

    if depth < MAX_NESTED_JSON_DEPTH && (bytes.contains(&b'{') || bytes.contains(&b'[')) {
        let mut mask_spans = Vec::new();
        let mut base = 0usize;
        while base < bytes.len() {
            let valid_len = match std::str::from_utf8(&bytes[base..]) {
                Ok(s) => s.len(),
                Err(e) => e.valid_up_to(),
            };
            if valid_len > 0 {
                let chunk_bytes = &bytes[base..base + valid_len];
                let chunk_str = std::str::from_utf8(chunk_bytes).unwrap_or("");
                if chunk_bytes.contains(&b'{') || chunk_bytes.contains(&b'[') {
                    let mut idx = 0usize;
                    let mut too_deep_openers: Option<Vec<bool>> = None;
                    while idx < chunk_bytes.len() {
                        if matches!(chunk_bytes[idx], b'{' | b'[') && starts_raw_json_container(chunk_bytes, idx) {
                            if too_deep_openers.as_ref().is_some_and(|td| td[idx]) {
                                idx += 1;
                                continue;
                            }
                            let mut stream = serde_json::Deserializer::from_str(&chunk_str[idx..]).into_iter::<Value>();
                            match stream.next() {
                                Some(Ok(val)) => {
                                    let consumed = stream.byte_offset();
                                    if consumed > 0 && idx + consumed <= chunk_bytes.len() {
                                        if has_unredacted_closing_keymaterial_tag_json(&val, depth + 1) {
                                            return true;
                                        }
                                        mask_spans.push((base + idx, base + idx + consumed));
                                        idx += consumed;
                                        continue;
                                    }
                                }
                                Some(Err(ref e)) if is_serde_json_recursion_limit_err(e) => {
                                    if let Some(next_idx) = skip_excess_json_openers(chunk_bytes, idx) {
                                        idx = next_idx;
                                        continue;
                                    }
                                    let td = too_deep_openers
                                        .get_or_insert_with(|| compute_too_deep_json_openers(chunk_bytes, idx));
                                    if td[idx] {
                                        idx += 1;
                                        continue;
                                    }
                                }
                                _ => {}
                            }
                        }
                        idx += 1;
                    }
                }
            }
            if base + valid_len >= bytes.len() {
                break;
            }
            let err_len = match std::str::from_utf8(&bytes[base + valid_len..]) {
                Ok(_) => 0,
                Err(e) => e.error_len().unwrap_or(bytes.len() - (base + valid_len)),
            };
            base += valid_len + err_len.max(1);
        }
        if !mask_spans.is_empty() {
            let mut masked = bytes.to_vec();
            for (ms, me) in mask_spans {
                masked[ms..me].fill(b'_');
            }
            return raw_string_has_unredacted_closing_keymaterial_tag(&masked, true);
        }
        return raw_string_has_unredacted_closing_keymaterial_tag(bytes, true);
    }

    raw_string_has_unredacted_closing_keymaterial_tag(bytes, true)
}

pub(crate) fn is_valid_escaped_markdown_title(raw: &[u8]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'<' | b'>' => return false,
            b'\\' => {
                let Some(&next) = raw.get(i + 1) else {
                    return false;
                };
                if !matches!(next, b'\\' | b'#' | b'[' | b']' | b'`' | b'|') {
                    return false;
                }
                i += 2;
            }
            b'&' => {
                if raw[i..].starts_with(b"&amp;") {
                    i += 5;
                } else if raw[i..].starts_with(b"&lt;") || raw[i..].starts_with(b"&gt;") {
                    i += 4;
                } else {
                    return false;
                }
            }
            _ => i += 1,
        }
    }
    true
}

pub(crate) fn unescape_markdown_title(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && let Some(&next) = raw.get(i + 1)
            && matches!(next, b'\\' | b'#' | b'[' | b']' | b'`' | b'|')
        {
            out.push(next);
            i += 2;
        } else if raw[i..].starts_with(b"&lt;") {
            out.push(b'<');
            i += 4;
        } else if raw[i..].starts_with(b"&gt;") {
            out.push(b'>');
            i += 4;
        } else if raw[i..].starts_with(b"&amp;") {
            out.push(b'&');
            i += 5;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

pub(crate) fn verify_markdown_title_line(raw_title: &[u8], depth: usize) -> Result<(), ReportError> {
    if is_valid_escaped_markdown_title(raw_title) {
        let unescaped = unescape_markdown_title(raw_title);
        assert_r4_clean_decoded_cell_with_depth(&unescaped, depth)
    } else {
        assert_r4_clean_decoded_cell_with_depth(raw_title, depth)
    }
}

pub(crate) fn is_valid_escaped_markdown_cell(raw: &[u8]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        match raw[i] {
            b'[' | b']' | b'`' | b'|' | b'>' => return false,
            b'<' => {
                if raw[i..].starts_with(b"<br>") {
                    i += 4;
                } else {
                    return false;
                }
            }
            b'\\' => {
                let Some(&next) = raw.get(i + 1) else {
                    return false;
                };
                if !matches!(next, b'\\' | b'|' | b'[' | b']' | b'`') {
                    return false;
                }
                i += 2;
            }
            b'&' => {
                if raw[i..].starts_with(b"&amp;") {
                    i += 5;
                } else if raw[i..].starts_with(b"&lt;") || raw[i..].starts_with(b"&gt;") {
                    i += 4;
                } else {
                    return false;
                }
            }
            _ => i += 1,
        }
    }
    true
}

pub(crate) fn unescape_strict_markdown_cell(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\'
            && let Some(&next) = raw.get(i + 1)
            && matches!(next, b'\\' | b'|' | b'[' | b']' | b'`')
        {
            out.push(next);
            i += 2;
        } else if raw[i..].starts_with(b"&lt;") {
            out.push(b'<');
            i += 4;
        } else if raw[i..].starts_with(b"&gt;") {
            out.push(b'>');
            i += 4;
        } else if raw[i..].starts_with(b"&amp;") {
            out.push(b'&');
            i += 5;
        } else if raw[i..].starts_with(b"<br>") {
            out.push(b'\n');
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

pub(crate) fn verify_markdown_table_cell(cell: &[u8], depth: usize) -> Result<(), ReportError> {
    if is_valid_escaped_markdown_cell(cell) {
        let unescaped = unescape_strict_markdown_cell(cell);
        return assert_r4_clean_decoded_cell_with_depth(&unescaped, depth);
    }
    let full_unescaped = unescape_markdown_cell(cell);
    match assert_r4_clean_decoded_cell_with_depth(&full_unescaped, depth) {
        Ok(()) => Ok(()),
        Err(err) => {
            if contains_ascii_case_insensitive(cell, b"<br>") {
                let bs_pipe = unescape_markdown_bs_and_pipe(cell);
                if !has_unredacted_closing_keymaterial_tag_with_depth(&bs_pipe, depth)
                    && assert_r4_clean_decoded_cell_with_depth(&bs_pipe, depth).is_ok()
                {
                    return Ok(());
                }
            }
            Err(err)
        }
    }
}

pub(crate) fn unescape_markdown_cell(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if !raw.contains(&b'\\') && !contains_ascii_case_insensitive(raw, b"<br>") {
        return std::borrow::Cow::Borrowed(raw);
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'\\' {
            if let Some(&next) = raw.get(i + 1)
                && matches!(next, b'\\' | b'|')
            {
                out.push(next);
                i += 2;
                continue;
            }
            out.push(b'\\');
            i += 1;
        } else if raw.get(i..i + 4).is_some_and(|s| s.eq_ignore_ascii_case(b"<br>")) {
            out.push(b'\n');
            i += 4;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    std::borrow::Cow::Owned(out)
}

pub(crate) fn split_markdown_row_cells(line: &[u8]) -> Vec<&[u8]> {
    let mut cells = Vec::new();
    let mut i = 1usize;
    let mut cell_start = 1usize;

    while i < line.len() {
        if line[i] == b'\\' {
            i += if i + 1 < line.len() { 2 } else { 1 };
        } else if line[i] == b'|' {
            cells.push(&line[cell_start..i]);
            i += 1;
            cell_start = i;
        } else {
            i += 1;
        }
    }

    if cell_start < line.len() && !line[cell_start..].trim_ascii().is_empty() {
        cells.push(&line[cell_start..]);
    }

    cells
}

pub(crate) fn assert_r4_clean_for_format(bytes: &[u8], format: ExportFormat) -> Result<(), ReportError> {
    match format {
        ExportFormat::Csv => match parse_rfc4180_csv_fields(bytes) {
            Ok(fields) => {
                for field in fields {
                    assert_r4_clean_decoded_cell(&field)?;
                }
                Ok(())
            }
            Err(err) => {
                assert_r4_clean_bytes_internal(bytes, true, true, false)?;
                Err(err)
            }
        },
        ExportFormat::Tsv => {
            for line in bytes.split(|&b| b == b'\n') {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if line.is_empty() {
                    continue;
                }
                for cell in line.split(|&b| b == b'\t') {
                    assert_r4_clean_decoded_cell(cell)?;
                }
            }
            Ok(())
        }
        ExportFormat::Json => {
            if let Ok(val) = serde_json::from_slice::<Value>(bytes) {
                assert_r4_clean_json_value(&val)
            } else {
                assert_r4_clean_bytes_internal(bytes, false, true, false)
            }
        }
        ExportFormat::Jsonl => {
            for line in bytes.split(|&b| b == b'\n') {
                let trimmed = line.trim_ascii();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(val) = serde_json::from_slice::<Value>(trimmed) {
                    assert_r4_clean_json_value(&val)?;
                } else {
                    assert_r4_clean_bytes_internal(trimmed, false, true, false)?;
                }
            }
            Ok(())
        }
        ExportFormat::Html | ExportFormat::HtmlVertical => verify_html_with_embedded_json(bytes, 0),
        ExportFormat::Markdown => {
            for (line_idx, line) in bytes.split(|&b| b == b'\n').enumerate() {
                let line = line.strip_suffix(b"\r").unwrap_or(line);
                if line_idx == 0 && line.starts_with(b"# ") {
                    verify_markdown_title_line(&line[2..], 0)?;
                } else if is_strict_markdown_table_line(line, true) {
                    for raw_cell in split_markdown_row_cells(line.trim_ascii()) {
                        let cell = raw_cell.strip_prefix(b" ").unwrap_or(raw_cell);
                        let cell = cell.strip_suffix(b" ").unwrap_or(cell);
                        verify_markdown_table_cell(cell, 0)?;
                    }
                } else if !line.is_empty() {
                    assert_r4_clean_decoded_cell(line)?;
                }
            }
            Ok(())
        }
    }
}
