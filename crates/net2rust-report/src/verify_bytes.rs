//! Byte-level R4 clean verification, embedded JSON span masking, and HTML entity decoding.

use serde_json::Value;

use super::*;

pub(crate) fn unescape_csv_field(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'"' && raw.get(i + 1) == Some(&b'"') {
            out.push(b'"');
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

pub(crate) fn mask_json_span_preserving_delims(buf: &mut [u8], start: usize, end: usize) -> bool {
    if end < start + 2 {
        return false;
    }
    let opener = buf[start];
    let closer = if opener == b'{' { b'}' } else { b']' };
    if buf[end - 1] == closer && buf[start + 1..end - 1].iter().all(|&b| b == b' ') {
        return false;
    }
    buf[start] = opener;
    buf[start + 1..end - 1].fill(b' ');
    buf[end - 1] = closer;
    true
}

pub(crate) fn find_embedded_json_mask_spans(
    bytes: &[u8],
    depth: usize,
    from_json_value: bool,
    check_raw_u0027: bool,
) -> Result<Vec<(usize, usize)>, ReportError> {
    if depth >= MAX_NESTED_JSON_DEPTH || (!bytes.contains(&b'{') && !bytes.contains(&b'[')) {
        return Ok(Vec::new());
    }

    let mut all_mask_spans = Vec::new();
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
                let mut open_km_ranges_opt: Option<Vec<(usize, usize)>> = None;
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
                                    assert_r4_clean_json_value_inner(&val, depth + 1)?;
                                    let span = &chunk_bytes[idx..idx + consumed];
                                    let keep_unmasked = json_span_has_quote_parity_hazard(span) && {
                                        let open_km_ranges = open_km_ranges_opt.get_or_insert_with(|| {
                                            compute_open_keymaterial_tag_ranges(chunk_bytes, from_json_value)
                                        });
                                        pos_in_sorted_ranges(open_km_ranges, idx)
                                            || (check_raw_u0027 && raw_json_span_has_u0027_apos_km_leak(span))
                                    };
                                    if !keep_unmasked {
                                        all_mask_spans.push((base + idx, base + idx + consumed));
                                    }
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

    Ok(all_mask_spans)
}

pub(crate) fn assert_r4_clean_embedded_json_in_bytes(
    work_bytes: &mut [u8],
    depth: usize,
    from_json_value: bool,
) -> Result<bool, ReportError> {
    assert_r4_clean_embedded_json_in_bytes_with_options(work_bytes, depth, from_json_value, true)
}

pub(crate) fn assert_r4_clean_embedded_json_in_bytes_with_options(
    work_bytes: &mut [u8],
    depth: usize,
    from_json_value: bool,
    check_raw_u0027: bool,
) -> Result<bool, ReportError> {
    let spans = find_embedded_json_mask_spans(work_bytes, depth, from_json_value, check_raw_u0027)?;
    let mut modified = false;
    for (ms, me) in spans {
        if mask_json_span_preserving_delims(work_bytes, ms, me) {
            modified = true;
        }
    }
    Ok(modified)
}

pub(crate) fn assert_r4_clean_embedded_json_in_bytes_cow(
    work_bytes: &mut std::borrow::Cow<'_, [u8]>,
    depth: usize,
    from_json_value: bool,
    check_raw_u0027: bool,
) -> Result<bool, ReportError> {
    let spans = find_embedded_json_mask_spans(work_bytes, depth, from_json_value, check_raw_u0027)?;
    if spans.is_empty() {
        return Ok(false);
    }
    let buf = work_bytes.to_mut();
    let mut modified = false;
    for (ms, me) in spans {
        if mask_json_span_preserving_delims(buf, ms, me) {
            modified = true;
        }
    }
    Ok(modified)
}

pub(crate) fn assert_r4_clean_bytes_internal(
    bytes: &[u8],
    allow_csv: bool,
    allow_json_ctx: bool,
    allow_markdown: bool,
) -> Result<(), ReportError> {
    assert_r4_clean_bytes_with_depth(bytes, allow_csv, allow_json_ctx, allow_markdown, 0, true)
}

pub(crate) fn assert_r4_clean_bytes_with_depth(
    bytes: &[u8],
    allow_csv: bool,
    allow_json_ctx: bool,
    allow_markdown: bool,
    depth: usize,
    allow_tsv_tabs: bool,
) -> Result<(), ReportError> {
    assert_r4_clean_bytes_with_depth_and_origin(
        bytes,
        allow_csv,
        allow_json_ctx,
        allow_markdown,
        depth,
        allow_tsv_tabs,
        false,
    )
}

pub(crate) fn assert_r4_clean_bytes_with_depth_and_origin(
    bytes: &[u8],
    allow_csv: bool,
    allow_json_ctx: bool,
    allow_markdown: bool,
    depth: usize,
    allow_tsv_tabs: bool,
    from_json_value: bool,
) -> Result<(), ReportError> {
    assert_r4_clean_bytes_with_options(
        bytes,
        allow_csv,
        allow_json_ctx,
        allow_markdown,
        depth,
        allow_tsv_tabs,
        from_json_value,
        true,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn assert_r4_clean_bytes_with_options(
    bytes: &[u8],
    allow_csv: bool,
    allow_json_ctx: bool,
    allow_markdown: bool,
    depth: usize,
    allow_tsv_tabs: bool,
    from_json_value: bool,
    run_embedded_json_pass: bool,
    run_html_pass: bool,
) -> Result<(), ReportError> {
    if !allow_csv && !allow_json_ctx && !allow_markdown && !contains_ascii_case_insensitive(bytes, b"keymaterial") {
        return Ok(());
    }
    let doc_has_md_separator = allow_markdown && document_has_markdown_separator(bytes);
    let trimmed_doc = bytes.trim_ascii();
    let allow_md_table_lines =
        allow_markdown && (doc_has_md_separator || (!trimmed_doc.contains(&b'\n') && !trimmed_doc.contains(&b'\r')));
    let mut lower_bytes_opt: Option<Vec<u8>> = None;
    let csv_ranges = if allow_csv && bytes.contains(&b'"') {
        let lower = lower_bytes_opt.get_or_insert_with(|| to_ascii_lowercase_vec(bytes));
        collect_rfc4180_csv_quoted_content_ranges(lower, allow_md_table_lines, doc_has_md_separator)
    } else {
        Vec::new()
    };

    let mut work_bytes = std::borrow::Cow::Borrowed(bytes);
    let mut masked_any = false;

    if allow_md_table_lines {
        let mut line_start = 0usize;
        while line_start < bytes.len() {
            let line_end = find_byte(bytes, line_start, b'\n').unwrap_or(bytes.len());
            let line = bytes[line_start..line_end]
                .strip_suffix(b"\r")
                .unwrap_or(&bytes[line_start..line_end]);
            let inside_csv = csv_ranges
                .iter()
                .any(|&(cs, ce, _)| cs <= line_start && line_start < ce);
            if !inside_csv && is_strict_markdown_table_line(line, doc_has_md_separator) {
                for raw_cell in split_markdown_row_cells(line.trim_ascii()) {
                    let cell = raw_cell.strip_prefix(b" ").unwrap_or(raw_cell);
                    let cell = cell.strip_suffix(b" ").unwrap_or(cell);
                    verify_markdown_table_cell(cell, depth)?;
                }
                work_bytes.to_mut()[line_start..line_end].fill(b'_');
                masked_any = true;
            } else if !inside_csv && doc_has_md_separator && line_start == 0 && line.starts_with(b"# ") {
                verify_markdown_title_line(&line[2..], depth)?;
                work_bytes.to_mut()[line_start..line_end].fill(b'_');
                masked_any = true;
            }
            line_start = line_end + 1;
        }
    }

    let mut unclosed_csv_ranges = Vec::new();
    for &(cs, ce, is_closed) in &csv_ranges {
        if is_closed {
            let unescaped = unescape_csv_field(&bytes[cs..ce]);
            if depth < MAX_NESTED_JSON_DEPTH {
                assert_r4_clean_decoded_cell_with_depth(&unescaped, depth + 1)?;
            } else {
                assert_r4_clean_decoded_cell_inner_with_options(&unescaped, depth, false, from_json_value, false)?;
            }
            work_bytes.to_mut()[cs..ce].fill(b'_');
            masked_any = true;
        } else {
            unclosed_csv_ranges.push((cs, ce));
        }
    }

    if run_html_pass && allow_json_ctx && depth < MAX_NESTED_JSON_DEPTH && bytes.contains(&b'<') {
        let mut line_start = 0usize;
        while line_start < bytes.len() {
            let line_end = find_byte(bytes, line_start, b'\n').unwrap_or(bytes.len());
            let trimmed_end = if line_end > line_start && bytes[line_end - 1] == b'\r' {
                line_end - 1
            } else {
                line_end
            };
            let touches_csv = csv_ranges.iter().any(|&(cs, ce, _)| cs < line_end && line_start < ce);
            let is_md = allow_md_table_lines
                && is_strict_markdown_table_line(&bytes[line_start..trimmed_end], doc_has_md_separator);
            if !touches_csv && !is_md && line_start < trimmed_end {
                if allow_tsv_tabs {
                    let mut cell_start = line_start;
                    while cell_start <= trimmed_end {
                        let cell_end = find_byte(&bytes[..trimmed_end], cell_start, b'\t').unwrap_or(trimmed_end);
                        if cell_start < cell_end && is_html_document_or_fragment(&bytes[cell_start..cell_end]) {
                            verify_html_with_embedded_json_with_origin(
                                &bytes[cell_start..cell_end],
                                depth + 1,
                                from_json_value,
                            )?;
                            work_bytes.to_mut()[cell_start..cell_end].fill(b'_');
                            masked_any = true;
                        }
                        if cell_end >= trimmed_end {
                            break;
                        }
                        cell_start = cell_end + 1;
                    }
                } else if is_html_document_or_fragment(&bytes[line_start..trimmed_end]) {
                    verify_html_with_embedded_json_with_origin(
                        &bytes[line_start..trimmed_end],
                        depth + 1,
                        from_json_value,
                    )?;
                    work_bytes.to_mut()[line_start..trimmed_end].fill(b'_');
                    masked_any = true;
                }
            }
            line_start = line_end + 1;
        }
    }

    if allow_json_ctx
        && run_embedded_json_pass
        && assert_r4_clean_embedded_json_in_bytes_cow(&mut work_bytes, depth, from_json_value, true)?
    {
        masked_any = true;
    }

    if !contains_ascii_case_insensitive(&work_bytes, b"keymaterial") {
        return Ok(());
    }

    let lower_work = if masked_any {
        to_ascii_lowercase_vec(&work_bytes)
    } else {
        lower_bytes_opt.unwrap_or_else(|| to_ascii_lowercase_vec(bytes))
    };

    let mut csv_dbl_state: Option<(usize, usize, bool)> = None;
    let mut json_tracker = JsonContextTracker::with_markdown_separator(allow_md_table_lines, doc_has_md_separator);
    if allow_json_ctx && has_html_entity_json_delim(&lower_work) {
        json_tracker.html_entity_quotes = true;
    }
    let (single_u0022_json_ctx, double_u0022_json_ctx) = if contains_ascii_case_insensitive(&lower_work, b"u0022") {
        precompute_u0022_json_ctx(&lower_work, false, None)
    } else {
        (false, false)
    };
    let mut cursor = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];

    while let Some(OpeningTagMatch {
        open_start,
        after_name,
        syntax,
        opened_with_u003c,
    }) = find_opening_keymaterial_tag(&lower_work, cursor, allow_json_ctx || double_u0022_json_ctx)
    {
        let (ctx, bound_end) = if !allow_json_ctx {
            if is_double_escaped_tag_open(&lower_work, open_start) && !double_u0022_json_ctx {
                cursor = after_name;
                continue;
            }
            let decoded_u0022_ctx = single_u0022_json_ctx || double_u0022_json_ctx;
            let effective_in_json_string = decoded_u0022_ctx && (syntax == TagSyntax::HtmlEscaped || opened_with_u003c);
            (
                TagScanContext {
                    in_json_string: effective_in_json_string,
                    in_double_escaped_json: double_u0022_json_ctx,
                    allow_double_bs: double_u0022_json_ctx,
                    opened_with_u003c,
                    allow_tsv_tabs,
                    in_decoded_u0022_json_ctx: decoded_u0022_ctx,
                    ..TagScanContext::default()
                },
                lower_work.len(),
            )
        } else if let Some((cs, ce)) = unclosed_csv_ranges
            .iter()
            .copied()
            .find(|&(cs, ce)| cs <= open_start && open_start < ce)
        {
            let (in_json_string, rel_string_start, in_nested_json_string) =
                is_csv_field_in_json_string(&lower_work[cs..open_start]);
            if is_double_escaped_tag_open(&lower_work, open_start) && !in_json_string {
                cursor = after_name;
                continue;
            }
            let has_double_escaped_gap = check_csv_field_double_escaped(
                &lower_work,
                cs,
                rel_string_start,
                in_json_string,
                cursor,
                open_start,
                &mut csv_dbl_state,
            );
            let in_double_escaped_json = in_nested_json_string
                || has_double_escaped_gap
                || (in_json_string && is_double_escaped_tag_open(&lower_work, open_start));
            (
                TagScanContext {
                    in_csv_field: true,
                    in_json_string,
                    in_markdown_json_string: false,
                    in_markdown_table_line: false,
                    in_double_escaped_json,
                    in_nested_json_string,
                    allow_double_bs: in_json_string,
                    opened_with_u003c,
                    allow_tsv_tabs: false,
                    in_decoded_u0022_json_ctx: false,
                },
                ce,
            )
        } else {
            let (in_json_string, in_markdown_json_string, in_markdown_table_line, in_nested_json_string) =
                json_tracker.advance_to(&lower_work, open_start);
            if is_double_escaped_tag_open(&lower_work, open_start) && !in_json_string && !double_u0022_json_ctx {
                cursor = after_name;
                continue;
            }
            let has_double_escaped_gap =
                in_json_string && json_tracker.mark_double_escaped_gap(&lower_work, cursor, open_start);
            let decoded_u0022_ctx = !in_json_string && (single_u0022_json_ctx || double_u0022_json_ctx);
            let effective_in_json_string =
                in_json_string || (decoded_u0022_ctx && (syntax == TagSyntax::HtmlEscaped || opened_with_u003c));
            let in_double_escaped_json = in_markdown_json_string
                || in_nested_json_string
                || has_double_escaped_gap
                || (!in_json_string && double_u0022_json_ctx)
                || (in_json_string && is_double_escaped_tag_open(&lower_work, open_start));
            (
                TagScanContext {
                    in_csv_field: false,
                    in_json_string: effective_in_json_string,
                    in_markdown_json_string,
                    in_markdown_table_line,
                    in_double_escaped_json,
                    in_nested_json_string,
                    allow_double_bs: in_json_string || (!in_json_string && double_u0022_json_ctx),
                    opened_with_u003c,
                    allow_tsv_tabs,
                    in_decoded_u0022_json_ctx: decoded_u0022_ctx,
                },
                lower_work.len(),
            )
        };

        let bounded = &lower_work[..bound_end];
        let Some((close_start, open_end, is_self_closing)) =
            find_tag_close_quote_aware_cached(bounded, after_name, syntax, ctx, &mut unredacted_close_cache)
        else {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: unclosed <keyMaterial> opening tag detected in exported bytes".to_string(),
            ));
        };

        if find_ascii_bytes(&lower_work[after_name..close_start], 0, b"keymaterial").is_some()
            && has_unredacted_inner_keymaterial_in_span(
                &lower_work,
                after_name,
                close_start,
                allow_json_ctx || double_u0022_json_ctx,
                ctx,
            )
        {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: unredacted <keyMaterial> inside <keyMaterial> attributes detected in exported bytes"
                    .to_string(),
            ));
        }

        if is_self_closing {
            cursor = open_end;
            continue;
        }

        let Some((close_tag_start, close_tag_end)) =
            find_closing_keymaterial_tag(bounded, open_end, syntax, ctx.allow_double_bs)
        else {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: truncated unclosed <keyMaterial> value detected in exported bytes".to_string(),
            ));
        };

        let inner = lower_work[open_end..close_tag_start].trim_ascii();
        if inner != b"[redacted]" {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: unredacted <keyMaterial> value detected in exported bytes".to_string(),
            ));
        }
        cursor = close_tag_end;
    }

    Ok(())
}

pub(crate) fn unescape_html_entities(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let Some(amp) = find_byte(raw, i, b'&') else {
            out.extend_from_slice(&raw[i..]);
            break;
        };
        if amp > i {
            out.extend_from_slice(&raw[i..amp]);
        }
        let rest = &raw[amp..];
        if rest.get(..6).is_some_and(|s| s.eq_ignore_ascii_case(b"&quot;")) {
            out.push(b'"');
            i = amp + 6;
        } else if rest.get(..6).is_some_and(|s| s.eq_ignore_ascii_case(b"&apos;")) {
            out.push(b'\'');
            i = amp + 6;
        } else if rest.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"&lt;")) {
            out.push(b'<');
            i = amp + 4;
        } else if rest.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"&gt;")) {
            out.push(b'>');
            i = amp + 4;
        } else if rest.get(..5).is_some_and(|s| s.eq_ignore_ascii_case(b"&amp;")) {
            out.push(b'&');
            i = amp + 5;
        } else if let Some((cp, len)) = parse_html_numeric_char_ref(rest)
            && let Some(ch) = char::from_u32(cp)
        {
            let mut buf = [0u8; 4];
            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
            i = amp + len;
        } else {
            out.push(b'&');
            i = amp + 1;
        }
    }
    out
}

#[inline]
pub(crate) fn unescape_html_entities_cow(raw: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    if raw.contains(&b'&') {
        std::borrow::Cow::Owned(unescape_html_entities(raw))
    } else {
        std::borrow::Cow::Borrowed(raw)
    }
}

pub(crate) fn raw_keymaterial_name_end(lower_bytes: &[u8], pos: usize) -> Option<usize> {
    if lower_bytes.get(pos) != Some(&b'<') {
        return None;
    }
    let mut name_end = pos + 1;
    while name_end < lower_bytes.len() && (is_xml_ncname_char(lower_bytes[name_end]) || lower_bytes[name_end] == b':') {
        name_end += 1;
    }
    let name = &lower_bytes[pos + 1..name_end];
    let is_km_name = name == b"keymaterial"
        || (name.ends_with(b":keymaterial")
            && name.len() > ":keymaterial".len()
            && name[..name.len() - ":keymaterial".len()]
                .iter()
                .all(|&b| is_xml_ncname_char(b)));
    if !is_km_name {
        return None;
    }
    let after = &lower_bytes[name_end..];
    let is_boundary = matches!(
        lower_bytes.get(name_end).copied(),
        Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
    ) || after.starts_with(b"<br>")
        || after.starts_with(b"\\/")
        || after.starts_with(b"\\\\/")
        || starts_with_escaped_ws(after, true).is_some()
        || matches!(
            match_json_u00_char(after, true),
            Some((b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n', _))
        );
    is_boundary.then_some(name_end)
}

pub(crate) fn is_raw_keymaterial_open_at(lower_bytes: &[u8], pos: usize) -> bool {
    raw_keymaterial_name_end(lower_bytes, pos).is_some()
}

pub(crate) fn find_html_open_tag_end(lower_bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = pos + 1;
    let mut quote: Option<u8> = None;
    let mut km_close_cache: [Option<Option<usize>>; 2] = [None, None];
    let mut no_raw_closing_km = false;
    while i < lower_bytes.len() {
        let b = lower_bytes[i];
        if let Some(q) = quote {
            if b == b'<'
                && let Some(name_end) = raw_keymaterial_name_end(lower_bytes, i)
            {
                if let Some((_cs, km_open_end, is_self_closing)) = find_tag_close_quote_aware_cached(
                    lower_bytes,
                    name_end,
                    TagSyntax::Raw,
                    TagScanContext {
                        allow_double_bs: true,
                        ..TagScanContext::default()
                    },
                    &mut km_close_cache,
                ) {
                    let km_end = if !is_self_closing && !no_raw_closing_km {
                        if let Some((_cs, km_close_end)) =
                            find_closing_keymaterial_tag(lower_bytes, km_open_end, TagSyntax::Raw, true)
                        {
                            km_close_end
                        } else {
                            no_raw_closing_km = true;
                            km_open_end
                        }
                    } else {
                        km_open_end
                    };
                    if !lower_bytes[name_end..km_end].contains(&q) {
                        i = km_end;
                        continue;
                    }
                }
                if let Some((_cs, km_close_end)) =
                    find_closing_keymaterial_tag(lower_bytes, name_end, TagSyntax::Raw, true)
                {
                    return Some(km_close_end);
                }
                return None;
            }
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'"' | b'\'') {
            quote = Some(b);
        } else if b == b'<'
            && let Some(name_end) = raw_keymaterial_name_end(lower_bytes, i)
            && let Some((_cs, km_open_end, is_self_closing)) = find_tag_close_quote_aware_cached(
                lower_bytes,
                name_end,
                TagSyntax::Raw,
                TagScanContext {
                    allow_double_bs: true,
                    ..TagScanContext::default()
                },
                &mut km_close_cache,
            )
        {
            if !is_self_closing && !no_raw_closing_km {
                if let Some((_cs, km_close_end)) =
                    find_closing_keymaterial_tag(lower_bytes, km_open_end, TagSyntax::Raw, true)
                {
                    i = km_close_end;
                    continue;
                }
                no_raw_closing_km = true;
            }
            i = km_open_end;
            continue;
        } else if b == b'>' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

pub(crate) fn find_html_close_tag(lower_bytes: &[u8], start: usize, tag: &[u8]) -> Option<(usize, usize)> {
    let mut i = start;
    while i + 2 + tag.len() < lower_bytes.len() {
        if lower_bytes[i] == b'<' && lower_bytes[i + 1] == b'/' {
            let after_name = i + 2 + tag.len();
            if lower_bytes.get(i + 2..after_name) == Some(tag) {
                let mut end = after_name;
                while end < lower_bytes.len() && lower_bytes[end].is_ascii_whitespace() {
                    end += 1;
                }
                if lower_bytes.get(end) == Some(&b'>') {
                    return Some((i, end + 1));
                }
            }
        }
        i += 1;
    }
    None
}

pub(crate) fn contains_block_html_tag(lower_bytes: &[u8], start: usize, block_tags: &[&[u8]]) -> bool {
    let mut i = start;
    let mut quote: Option<u8> = None;
    while i < lower_bytes.len() {
        let b = lower_bytes[i];
        if let Some(q) = quote {
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if matches!(b, b'"' | b'\'') {
            quote = Some(b);
            i += 1;
            continue;
        }
        if b == b'<' {
            if let Some(name_end) = raw_keymaterial_name_end(lower_bytes, i) {
                if let Some((_cs, km_open_end, is_self_closing)) = find_tag_close_quote_aware(
                    lower_bytes,
                    name_end,
                    TagSyntax::Raw,
                    TagScanContext {
                        allow_double_bs: true,
                        ..TagScanContext::default()
                    },
                ) {
                    if !is_self_closing
                        && let Some((_cs, km_close_end)) =
                            find_closing_keymaterial_tag(lower_bytes, km_open_end, TagSyntax::Raw, true)
                    {
                        i = km_close_end;
                        continue;
                    }
                    i = km_open_end;
                    continue;
                }
                i = name_end;
                continue;
            }
            if lower_bytes[i..].starts_with(b"<!--") {
                return true;
            }
            if lower_bytes[i..].starts_with(b"<!doctype")
                && matches!(
                    lower_bytes.get(i + 9).copied(),
                    Some(b'>' | b' ' | b'\t' | b'\r' | b'\n')
                )
            {
                return true;
            }
            for &tag in block_tags {
                let after = i + 1 + tag.len();
                if lower_bytes.get(i + 1..after) == Some(tag)
                    && matches!(
                        lower_bytes.get(after).copied(),
                        Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
                    )
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

pub(crate) fn contains_html_entity_bytes(lower_bytes: &[u8]) -> bool {
    let mut i = 0usize;
    while i < lower_bytes.len() {
        if lower_bytes[i] == b'&' {
            let rest = &lower_bytes[i..];
            if rest.starts_with(b"&quot;")
                || rest.starts_with(b"&apos;")
                || rest.starts_with(b"&lt;")
                || rest.starts_with(b"&gt;")
                || rest.starts_with(b"&amp;")
                || parse_html_numeric_char_ref(rest).is_some()
            {
                return true;
            }
        }
        i += 1;
    }
    false
}
