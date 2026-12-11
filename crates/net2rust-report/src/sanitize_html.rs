//! Escaped `<keyMaterial>` string sanitizer and streaming HTML attribute/fragment R4 sanitizer.

use serde_json::Value;

use super::*;

pub(crate) fn sanitize_escaped_keymaterial_in_str(s: &str) -> String {
    sanitize_escaped_keymaterial_in_str_with_marker_and_origin(s, None, false)
}

pub(crate) fn sanitize_escaped_keymaterial_in_str_with_marker_and_origin(
    s: &str,
    json_marker_prefix: Option<&[u8]>,
    from_json_value: bool,
) -> String {
    sanitize_escaped_keymaterial_in_str_with_options(s, json_marker_prefix, from_json_value, false)
}

pub(crate) fn sanitize_escaped_keymaterial_in_str_with_options(
    s: &str,
    json_marker_prefix: Option<&[u8]>,
    _from_json_value: bool,
    space_inside_json_string: bool,
) -> String {
    let lower_bytes = to_ascii_lowercase_vec(s.as_bytes());
    let has_dquote = s.contains('"');
    let allow_closed_csv = has_dquote && is_inline_prefixed_rfc4180_csv(s.as_bytes(), &lower_bytes);
    let unclosed_csv_ranges: Vec<(usize, usize)> = if has_dquote {
        collect_rfc4180_csv_quoted_content_ranges(&lower_bytes, false, false)
            .into_iter()
            .filter_map(|(cs, ce, is_closed)| (allow_closed_csv || !is_closed).then_some((cs, ce)))
            .collect()
    } else {
        Vec::new()
    };
    let mut csv_dbl_state: Option<(usize, usize, bool)> = None;
    let (html_json_lower, clean_cross_cell_km_spans): (std::borrow::Cow<'_, [u8]>, Vec<(usize, usize)>) =
        if is_html_document_or_fragment(s.as_bytes()) {
            let res = mask_html_tags_for_json_scan_detailed(&lower_bytes, space_inside_json_string);
            (std::borrow::Cow::Owned(res.masked), res.clean_cross_cell_km_spans)
        } else {
            (std::borrow::Cow::Borrowed(&lower_bytes), Vec::new())
        };
    let mut json_tracker = if has_html_entity_json_delim(&html_json_lower) {
        JsonContextTracker::with_html_entities()
    } else {
        JsonContextTracker::with_markdown(false)
    };
    let (single_u0022_json_ctx, double_u0022_json_ctx) = if contains_ascii_case_insensitive(&html_json_lower, b"u0022")
    {
        precompute_u0022_json_ctx(&html_json_lower, false, json_marker_prefix)
    } else {
        (false, false)
    };
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0usize;
    let mut modified = false;
    let mut clean_span_idx = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];
    let make_redacted_elem = |open_start: usize, after_name: usize, syntax: TagSyntax| -> String {
        let prefix = extract_keymaterial_prefix(s, open_start, after_name);
        match (syntax, prefix) {
            (TagSyntax::Raw, Some(p)) => format!("<{p}:keyMaterial>[REDACTED]</{p}:keyMaterial>"),
            (TagSyntax::Raw, None) => "<keyMaterial>[REDACTED]</keyMaterial>".to_string(),
            (TagSyntax::HtmlEscaped, Some(p)) => {
                format!("&lt;{p}:keyMaterial&gt;[REDACTED]&lt;/{p}:keyMaterial&gt;")
            }
            (TagSyntax::HtmlEscaped, None) => "&lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;".to_string(),
        }
    };

    while let Some(OpeningTagMatch {
        open_start,
        after_name,
        syntax,
        opened_with_u003c,
    }) = find_opening_keymaterial_tag(&lower_bytes, cursor, true)
    {
        if !s.is_char_boundary(open_start) || !s.is_char_boundary(after_name) {
            break;
        }

        let (ctx, bound_end) = if let Some((cs, ce)) = unclosed_csv_ranges
            .iter()
            .copied()
            .find(|&(cs, ce)| cs <= open_start && open_start < ce)
        {
            let (in_json_string, rel_string_start, in_nested_json_string) =
                is_csv_field_in_json_string(&lower_bytes[cs..open_start]);
            if is_double_escaped_tag_open(&lower_bytes, open_start) && !in_json_string {
                out.push_str(&s[cursor..after_name]);
                cursor = after_name;
                continue;
            }
            let has_double_escaped_gap = check_csv_field_double_escaped_with_marker(
                &lower_bytes,
                cs,
                rel_string_start,
                in_json_string,
                cursor,
                open_start,
                &mut csv_dbl_state,
                json_marker_prefix,
            );
            let in_double_escaped_json = in_nested_json_string
                || has_double_escaped_gap
                || (in_json_string && is_double_escaped_tag_open(&lower_bytes, open_start));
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
                json_tracker.advance_to(&html_json_lower, open_start);
            if is_double_escaped_tag_open(&lower_bytes, open_start) && !in_json_string && !double_u0022_json_ctx {
                out.push_str(&s[cursor..after_name]);
                cursor = after_name;
                continue;
            }
            let has_double_escaped_gap = in_json_string
                && json_tracker.mark_double_escaped_gap_with_marker(
                    &html_json_lower,
                    cursor,
                    open_start,
                    json_marker_prefix,
                );
            while clean_span_idx < clean_cross_cell_km_spans.len()
                && clean_cross_cell_km_spans[clean_span_idx].1 <= open_start
            {
                clean_span_idx += 1;
            }
            if let Some(&(cs, ce)) = clean_cross_cell_km_spans.get(clean_span_idx)
                && cs <= open_start
                && open_start < ce
                && s.is_char_boundary(ce)
            {
                out.push_str(&s[cursor..ce]);
                cursor = ce;
                continue;
            }
            let decoded_u0022_ctx = !in_json_string && (single_u0022_json_ctx || double_u0022_json_ctx);
            let effective_in_json_string =
                in_json_string || (decoded_u0022_ctx && (syntax == TagSyntax::HtmlEscaped || opened_with_u003c));
            let in_double_escaped_json = in_markdown_json_string
                || in_nested_json_string
                || has_double_escaped_gap
                || (!in_json_string && double_u0022_json_ctx)
                || (in_json_string && is_double_escaped_tag_open(&lower_bytes, open_start));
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
                    allow_tsv_tabs: true,
                    in_decoded_u0022_json_ctx: decoded_u0022_ctx,
                },
                lower_bytes.len(),
            )
        };

        let bounded = &lower_bytes[..bound_end];
        let Some((close_start, open_end, is_self_closing)) =
            find_tag_close_quote_aware_cached(bounded, after_name, syntax, ctx, &mut unredacted_close_cache)
        else {
            out.push_str(&s[cursor..open_start]);
            out.push_str(&make_redacted_elem(open_start, after_name, syntax));
            return out;
        };
        if !s.is_char_boundary(open_end) {
            break;
        }
        let dirty_attr_km = find_ascii_bytes(&lower_bytes[after_name..close_start], 0, b"keymaterial").is_some()
            && has_unredacted_inner_keymaterial_in_span(&lower_bytes, after_name, close_start, true, ctx);
        if is_self_closing {
            if dirty_attr_km {
                out.push_str(&s[cursor..open_start]);
                out.push_str(&make_redacted_elem(open_start, after_name, syntax));
                modified = true;
            } else {
                out.push_str(&s[cursor..open_end]);
            }
            cursor = open_end;
            continue;
        }
        let Some((close_tag_start, close_tag_end)) =
            find_closing_keymaterial_tag(bounded, open_end, syntax, ctx.allow_double_bs)
        else {
            out.push_str(&s[cursor..open_start]);
            out.push_str(&make_redacted_elem(open_start, after_name, syntax));
            return out;
        };
        if !s.is_char_boundary(close_tag_start) || !s.is_char_boundary(close_tag_end) {
            break;
        }
        if !dirty_attr_km && s[open_end..close_tag_start].trim() == "[REDACTED]" {
            out.push_str(&s[cursor..close_tag_end]);
        } else {
            out.push_str(&s[cursor..open_start]);
            out.push_str(&make_redacted_elem(open_start, after_name, syntax));
            modified = true;
        }
        cursor = close_tag_end;
    }

    if !modified {
        s.to_string()
    } else {
        out.push_str(&s[cursor..]);
        out
    }
}

pub(crate) fn escape_html_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn assert_r4_clean_html_attr_decoded_with_depth(decoded: &[u8], depth: usize) -> Result<(), ReportError> {
    assert_r4_clean_decoded_cell_inner_with_origin(decoded, depth.saturating_add(1), false, false)?;
    if contains_ascii_case_insensitive(decoded, b"\\u003c") {
        let trimmed = decoded.trim_ascii();
        let is_full_json = (trimmed.starts_with(b"{") || trimmed.starts_with(b"[") || trimmed.starts_with(b"\""))
            && serde_json::from_slice::<Value>(trimmed).is_ok();
        if !is_full_json {
            assert_r4_clean_bytes_with_depth(decoded, false, true, false, depth.saturating_add(1), false)?;
        }
    }
    Ok(())
}

pub(crate) fn starts_html_json_container(slice: &[u8], pos: usize) -> bool {
    let opener = slice[pos];
    let mut k = pos + 1;
    while k < slice.len() && slice[k].is_ascii_whitespace() {
        k += 1;
    }
    let Some(&next) = slice.get(k) else {
        return false;
    };
    match opener {
        b'{' => {
            next == b'}'
                || next == b'"'
                || (next == b'&'
                    && matches!(
                        match_html_quote_entity(&slice[k..]),
                        Some((HtmlQuoteMode::DoubleEntity, _))
                    ))
        }
        b'[' => {
            if matches!(next, b'"' | b'{' | b'[' | b']' | b'-' | b'0'..=b'9')
                || (next == b'&'
                    && matches!(
                        match_html_quote_entity(&slice[k..]),
                        Some((HtmlQuoteMode::DoubleEntity, _))
                    ))
            {
                return true;
            }
            for kw in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()] {
                if slice[k..].starts_with(kw) {
                    let after = slice.get(k + kw.len()).copied();
                    if matches!(after, None | Some(b' ' | b'\t' | b'\r' | b'\n' | b',' | b']')) {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn scan_html_json_container_end(slice: &[u8], pos: usize) -> usize {
    scan_html_json_container_end_with_csv(slice, pos, false)
}

pub(crate) fn scan_html_json_container_end_with_csv(slice: &[u8], pos: usize, allow_csv_doubled: bool) -> usize {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HtmlJsonStrMode {
        Raw,
        Entity,
        CsvDoubled,
    }
    let mut depth = 1usize;
    let mut str_mode: Option<HtmlJsonStrMode> = None;
    let mut p = pos + 1;
    while p < slice.len() && depth > 0 {
        if let Some(mode) = str_mode {
            if slice[p] == b'\\' {
                let bs = count_consecutive_backslashes(slice, p);
                if mode == HtmlJsonStrMode::Raw && slice.get(p + bs) == Some(&b'"') {
                    if bs.is_multiple_of(2) {
                        str_mode = None;
                    }
                    p += bs + 1;
                } else if mode == HtmlJsonStrMode::CsvDoubled && slice.get(p + bs..p + bs + 2) == Some(b"\"\"") {
                    if bs.is_multiple_of(2) {
                        str_mode = None;
                    }
                    p += bs + 2;
                } else if mode == HtmlJsonStrMode::Entity
                    && let Some((HtmlQuoteMode::DoubleEntity, len)) =
                        slice.get(p + bs..).and_then(match_html_quote_entity)
                {
                    if bs.is_multiple_of(2) {
                        str_mode = None;
                    }
                    p += bs + len;
                } else {
                    p += bs;
                }
            } else if mode == HtmlJsonStrMode::CsvDoubled && slice[p..].starts_with(b"\"\"") {
                str_mode = None;
                p += 2;
            } else if mode == HtmlJsonStrMode::Raw && slice[p] == b'"' {
                str_mode = None;
                p += 1;
            } else if mode == HtmlJsonStrMode::Entity
                && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&slice[p..])
            {
                str_mode = None;
                p += len;
            } else {
                p += 1;
            }
        } else if allow_csv_doubled && slice[p..].starts_with(b"\"\"") {
            str_mode = Some(HtmlJsonStrMode::CsvDoubled);
            p += 2;
        } else if slice[p] == b'"' {
            str_mode = Some(HtmlJsonStrMode::Raw);
            p += 1;
        } else if slice[p] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&slice[p..])
        {
            str_mode = Some(HtmlJsonStrMode::Entity);
            p += len;
        } else if matches!(slice[p], b'{' | b'[') {
            depth += 1;
            p += 1;
        } else if matches!(slice[p], b'}' | b']') {
            depth -= 1;
            p += 1;
        } else {
            p += 1;
        }
    }
    p
}

pub(crate) fn scan_html_entity_quoted_span(slice: &[u8], pos: usize) -> Option<usize> {
    let (HtmlQuoteMode::DoubleEntity, open_len) = match_html_quote_entity(slice.get(pos..)?)? else {
        return None;
    };
    let mut p = pos + open_len;
    while p < slice.len() {
        if slice[p] == b'\\' {
            let bs = count_consecutive_backslashes(slice, p);
            if let Some((HtmlQuoteMode::DoubleEntity, len)) = slice.get(p + bs..).and_then(match_html_quote_entity) {
                if bs.is_multiple_of(2) {
                    return Some(p + bs + len);
                }
                p += bs + len;
            } else {
                p += bs;
            }
        } else if slice[p] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&slice[p..])
        {
            return Some(p + len);
        } else {
            p += 1;
        }
    }
    None
}

pub(crate) fn has_unbalanced_html_double_quote_entities(lower_span: &[u8]) -> bool {
    let mut count = 0usize;
    let mut i = 0usize;
    while i < lower_span.len() {
        if lower_span[i] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&lower_span[i..])
        {
            count += 1;
            i += len;
            continue;
        }
        i += 1;
    }
    count % 2 == 1
}

pub(crate) fn opening_keymaterial_tag_at(lower: &[u8], pos: usize, allow_double_bs: bool) -> Option<OpeningTagMatch> {
    let rest = lower.get(pos..)?;
    let lt_len = if rest.starts_with(b"<") {
        1
    } else if allow_double_bs && rest.starts_with(b"\\\\u003c") {
        7
    } else if rest.starts_with(b"\\u003c") {
        6
    } else if rest.starts_with(b"&") {
        match_html_lt_entity(rest)?
    } else {
        return None;
    };
    let mut p = pos + lt_len;
    let mut has_colon = false;
    while p < lower.len() && (is_xml_ncname_char(lower[p]) || (!has_colon && lower[p] == b':')) {
        if lower[p] == b':' {
            has_colon = true;
            p += 1;
            break;
        }
        p += 1;
    }
    let km_start = if has_colon { p } else { pos + lt_len };
    if lower.get(km_start..km_start + 11) != Some(b"keymaterial".as_slice()) {
        return None;
    }
    let m = find_opening_keymaterial_tag(lower, pos, allow_double_bs)?;
    (m.open_start == pos).then_some(m)
}

#[inline]
pub(crate) fn range_overlaps_sorted_spans(spans: &[(usize, usize)], start: usize, end: usize) -> bool {
    if start >= end || spans.is_empty() {
        return false;
    }
    let idx = spans.partition_point(|&(_, e)| e <= start);
    idx < spans.len() && spans[idx].0 < end
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_unquoted_html_token_end_cached(
    attr_slice: &[u8],
    lower_attr_opt: &mut Option<Vec<u8>>,
    has_km: bool,
    start: usize,
    stop_on_eq: bool,
    unredacted_close_cache: &mut [Option<Option<usize>>; 2],
    no_closing_tag: &mut [bool; 2],
) -> usize {
    let mut k = start;
    while k < attr_slice.len()
        && !attr_slice[k].is_ascii_whitespace()
        && (!stop_on_eq || !matches!(attr_slice[k], b'=' | b'/' | b'>'))
    {
        if has_km && matches!(attr_slice[k], b'<' | b'\\' | b'&') {
            let lower_attr = lower_attr_opt.get_or_insert_with(|| to_ascii_lowercase_vec(attr_slice));
            if let Some(m) = opening_keymaterial_tag_at(lower_attr, k, true) {
                if let Some((_cs, km_open_end, is_self_closing)) = find_tag_close_quote_aware_cached(
                    lower_attr,
                    m.after_name,
                    m.syntax,
                    TagScanContext {
                        allow_double_bs: true,
                        opened_with_u003c: m.opened_with_u003c,
                        ..TagScanContext::default()
                    },
                    unredacted_close_cache,
                ) {
                    let mut end_pos = km_open_end;
                    let unbalanced_entity_quote = m.syntax == TagSyntax::Raw
                        && has_unbalanced_html_double_quote_entities(&lower_attr[m.after_name..km_open_end]);
                    if !is_self_closing || unbalanced_entity_quote {
                        let syn_idx = usize::from(m.syntax == TagSyntax::HtmlEscaped);
                        if !no_closing_tag[syn_idx] {
                            if let Some((_cs, km_close_end)) =
                                find_closing_keymaterial_tag(lower_attr, km_open_end, m.syntax, true)
                            {
                                end_pos = km_close_end;
                            } else {
                                no_closing_tag[syn_idx] = true;
                            }
                        }
                    }
                    k = end_pos;
                    continue;
                }
                return attr_slice.len();
            }
        }
        if matches!(attr_slice[k], b'{' | b'[') && starts_html_json_container(attr_slice, k) {
            k = scan_html_json_container_end(attr_slice, k);
            continue;
        }
        if attr_slice[k] == b'&'
            && let Some(span_end) = scan_html_entity_quoted_span(attr_slice, k)
        {
            k = span_end;
            continue;
        }
        k += 1;
    }
    k
}

pub(crate) fn find_split_keymaterial_in_attr(val_slice: &[u8]) -> Option<(usize, TagSyntax, bool)> {
    if !contains_ascii_case_insensitive(val_slice, b"keymaterial") {
        return None;
    }
    let lower = to_ascii_lowercase_vec(val_slice);
    let mut pos = 0usize;
    while let Some(m) = find_opening_keymaterial_tag(&lower, pos, true) {
        let ctx = TagScanContext {
            allow_double_bs: true,
            opened_with_u003c: m.opened_with_u003c,
            ..TagScanContext::default()
        };
        let Some((_cs, open_end, is_self_closing)) = find_tag_close_quote_aware(&lower, m.after_name, m.syntax, ctx)
        else {
            return Some((m.open_start, m.syntax, true));
        };
        if is_self_closing {
            pos = open_end;
            continue;
        }
        let Some((_cs, close_end)) = find_closing_keymaterial_tag(&lower, open_end, m.syntax, true) else {
            return Some((m.open_start, m.syntax, true));
        };
        pos = close_end;
    }
    None
}

pub(crate) fn sanitize_html_tag_attributes_r4(attr_slice: &[u8], depth: usize) -> String {
    let has_km = contains_ascii_case_insensitive(attr_slice, b"keymaterial");
    let mut lower_attr_opt: Option<Vec<u8>> = None;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];
    let mut no_closing_tag = [false; 2];
    let mut out = String::with_capacity(attr_slice.len());
    let mut k = 0usize;
    while k < attr_slice.len() {
        let loop_start = k;
        let ws_start = k;
        while k < attr_slice.len() && (attr_slice[k].is_ascii_whitespace() || matches!(attr_slice[k], b'/' | b'>')) {
            k += 1;
        }
        out.push_str(&String::from_utf8_lossy(&attr_slice[ws_start..k]));
        if k >= attr_slice.len() {
            break;
        }
        let name_start = k;
        k = scan_unquoted_html_token_end_cached(
            attr_slice,
            &mut lower_attr_opt,
            has_km,
            name_start,
            true,
            &mut unredacted_close_cache,
            &mut no_closing_tag,
        );
        let name_slice = &attr_slice[name_start..k];
        let name_raw_dirty = name_slice.contains(&b'<') && assert_r4_clean_raw_bytes(name_slice).is_err();
        let name_u003c_dirty = !name_raw_dirty
            && contains_ascii_case_insensitive(name_slice, b"\\u003c")
            && assert_r4_clean_html_attr_decoded_with_depth(name_slice, depth).is_err();
        if name_raw_dirty || name_u003c_dirty {
            let clean_name = sanitize_string_r4_inner(&String::from_utf8_lossy(name_slice), depth + 1);
            out.push_str(&clean_name);
        } else if name_slice.contains(&b'&') {
            let decoded = unescape_html_entities_cow(name_slice);
            if assert_r4_clean_html_attr_decoded_with_depth(&decoded, depth).is_err() {
                let clean_name = sanitize_string_r4_inner(&String::from_utf8_lossy(&decoded), depth + 1);
                out.push_str(&escape_html_text(&clean_name));
            } else {
                out.push_str(&String::from_utf8_lossy(name_slice));
            }
        } else {
            out.push_str(&String::from_utf8_lossy(name_slice));
        }
        let eq_ws_start = k;
        while k < attr_slice.len() && attr_slice[k].is_ascii_whitespace() {
            k += 1;
        }
        out.push_str(&String::from_utf8_lossy(&attr_slice[eq_ws_start..k]));
        if attr_slice.get(k) != Some(&b'=') {
            if k <= loop_start {
                let next = loop_start + 1;
                out.push_str(&String::from_utf8_lossy(&attr_slice[k..next]));
                k = next;
            }
            continue;
        }
        out.push('=');
        k += 1;
        let post_eq_ws = k;
        while k < attr_slice.len() && attr_slice[k].is_ascii_whitespace() {
            k += 1;
        }
        out.push_str(&String::from_utf8_lossy(&attr_slice[post_eq_ws..k]));
        if k >= attr_slice.len() {
            break;
        }
        if matches!(attr_slice[k], b'"' | b'\'') {
            let q = attr_slice[k];
            let val_start = k + 1;
            let mut val_end = val_start;
            while val_end < attr_slice.len() && attr_slice[val_end] != q {
                val_end += 1;
            }
            let has_close = val_end < attr_slice.len();
            k = if has_close { val_end + 1 } else { val_end };
            let val_slice = &attr_slice[val_start..val_end];
            out.push(q as char);
            if !val_slice.is_empty() {
                let decoded = unescape_html_entities_cow(val_slice);
                if assert_r4_clean_html_attr_decoded_with_depth(&decoded, depth).is_err() {
                    if let Some((km_open, km_syntax, allow_double_bs)) = find_split_keymaterial_in_attr(val_slice) {
                        let prefix_slice = &val_slice[..km_open];
                        if !prefix_slice.is_empty() {
                            let prefix_decoded = unescape_html_entities_cow(prefix_slice);
                            let clean_prefix =
                                sanitize_string_r4_inner(&String::from_utf8_lossy(&prefix_decoded), depth + 1);
                            out.push_str(&escape_html_text(&clean_prefix));
                        }
                        out.push_str("&lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;");
                        let lower_attr = lower_attr_opt.get_or_insert_with(|| to_ascii_lowercase_vec(attr_slice));
                        if let Some((_cs, rel_close_end)) =
                            find_closing_keymaterial_tag(&lower_attr[val_end..], 0, km_syntax, allow_double_bs)
                        {
                            k = val_end + rel_close_end;
                        } else {
                            k = attr_slice.len();
                        }
                        out.push(q as char);
                        continue;
                    }
                    let clean = sanitize_string_r4_inner(&String::from_utf8_lossy(&decoded), depth + 1);
                    out.push_str(&escape_html_text(&clean));
                } else {
                    out.push_str(&String::from_utf8_lossy(val_slice));
                }
            }
            if has_close {
                out.push(q as char);
            }
        } else {
            let val_start = k;
            k = scan_unquoted_html_token_end_cached(
                attr_slice,
                &mut lower_attr_opt,
                has_km,
                val_start,
                false,
                &mut unredacted_close_cache,
                &mut no_closing_tag,
            );
            let val_slice = &attr_slice[val_start..k];
            if !val_slice.is_empty() {
                let decoded = unescape_html_entities_cow(val_slice);
                if assert_r4_clean_html_attr_decoded_with_depth(&decoded, depth).is_err() {
                    let clean = sanitize_string_r4_inner(&String::from_utf8_lossy(&decoded), depth + 1);
                    let reescaped = escape_html_text(&clean);
                    if reescaped.bytes().any(|b| b.is_ascii_whitespace()) {
                        out.push('"');
                        out.push_str(&reescaped);
                        out.push('"');
                    } else {
                        out.push_str(&reescaped);
                    }
                } else {
                    out.push_str(&String::from_utf8_lossy(val_slice));
                }
            }
        }
        if k <= loop_start {
            k = loop_start + 1;
        }
    }
    out
}

pub(crate) fn sanitize_html_fragment_r4_with_origin(s: &str, depth: usize, from_json_value: bool) -> String {
    if depth >= MAX_NESTED_JSON_DEPTH {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let lower_bytes = to_ascii_lowercase_vec(bytes);
    let (cross_space_proj, clean_cross_cell_km_spans): (Option<Vec<u8>>, Vec<(usize, usize)>) =
        if contains_keymaterial_word(s)
            && contains_json_opener_or_html_entity(bytes)
            && mask_html_tags_for_json_scan_with_options(bytes, false).1
        {
            let res = mask_html_tags_for_json_scan_detailed(bytes, true);
            (Some(res.masked), res.clean_cross_cell_km_spans)
        } else {
            (None, Vec::new())
        };
    let mut cross_tracker = cross_space_proj.as_ref().map(|proj| {
        if has_html_entity_json_delim(proj) {
            JsonContextTracker::with_html_entities()
        } else {
            JsonContextTracker::with_markdown(false)
        }
    });
    let mut out = String::with_capacity(s.len());
    let mut text_buf = Vec::<u8>::new();
    let mut buf_start = 0usize;
    let mut i = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];

    let strip_or_unwrap_json_prefix = |sanitized: &str, prefix: &str, fallback_raw: &str| -> String {
        if let Some(rest) = sanitized.strip_prefix(prefix) {
            return rest.to_string();
        }
        if let Ok(Value::Object(mut m)) = serde_json::from_str::<Value>(sanitized)
            && let Some(v) = m.remove("_")
            && let Ok(enc) = serde_json::to_string(&v)
            && enc.len() >= 2
        {
            return enc[1..enc.len() - 1].to_string();
        }
        sanitize_string_r4_inner_with_origin(fallback_raw, depth + 1, from_json_value)
    };

    let flush_text = |text_buf: &mut Vec<u8>,
                      out: &mut String,
                      start_pos: usize,
                      cross_tracker: &mut Option<JsonContextTracker>| {
        if text_buf.is_empty() {
            return;
        }
        let cross_json_ctx = if let (Some(proj), Some(tracker)) = (cross_space_proj.as_ref(), cross_tracker.as_mut()) {
            let (in_j, _, _, _) = tracker.advance_to(proj, start_pos);
            in_j.then_some(tracker.in_entity_quote)
        } else {
            None
        };
        if let Some(in_entity_quote) = cross_json_ctx {
            let prefix = if in_entity_quote {
                "{&quot;_&quot;:&quot;"
            } else {
                "{\"_\":\""
            };
            let end_pos = start_pos + text_buf.len();
            let has_clean_overlap = range_overlaps_sorted_spans(&clean_cross_cell_km_spans, start_pos, end_pos);
            let mut check_buf = Vec::with_capacity(prefix.len() + text_buf.len());
            check_buf.extend_from_slice(prefix.as_bytes());
            check_buf.extend_from_slice(text_buf);
            if has_clean_overlap {
                let mut idx = clean_cross_cell_km_spans.partition_point(|&(_, e)| e <= start_pos);
                while idx < clean_cross_cell_km_spans.len() && clean_cross_cell_km_spans[idx].0 < end_pos {
                    let (cs, ce) = clean_cross_cell_km_spans[idx];
                    let rel_s = prefix.len() + cs.saturating_sub(start_pos);
                    let rel_e = prefix.len() + (ce.min(end_pos) - start_pos);
                    if rel_s < rel_e {
                        check_buf[rel_s..rel_e].fill(b' ');
                    }
                    idx += 1;
                }
            }
            if flush_html_text_buf_with_origin(&mut check_buf, depth, from_json_value).is_ok() {
                out.push_str(&String::from_utf8_lossy(text_buf));
            } else {
                let raw_lossy = String::from_utf8_lossy(text_buf);
                let mut clean_placeholders: Vec<(String, String)> = Vec::new();
                let effective_raw: std::borrow::Cow<'_, str> = if has_clean_overlap {
                    let mut nonce = 0usize;
                    let ph_prefix = loop {
                        let cand = format!("__GUAPKM{nonce}_");
                        if !raw_lossy.contains(&cand) {
                            break cand;
                        }
                        nonce += 1;
                    };
                    let mut masked_raw = String::with_capacity(raw_lossy.len());
                    let mut raw_cur = 0usize;
                    let mut idx = clean_cross_cell_km_spans.partition_point(|&(_, e)| e <= start_pos);
                    while idx < clean_cross_cell_km_spans.len() && clean_cross_cell_km_spans[idx].0 < end_pos {
                        let (cs, ce) = clean_cross_cell_km_spans[idx];
                        let rel_s = cs.saturating_sub(start_pos);
                        let rel_e = ce.min(end_pos) - start_pos;
                        if rel_s >= raw_cur && rel_e <= text_buf.len() {
                            masked_raw.push_str(&String::from_utf8_lossy(&text_buf[raw_cur..rel_s]));
                            let token = format!("{ph_prefix}{}_", clean_placeholders.len());
                            clean_placeholders.push((
                                token.clone(),
                                String::from_utf8_lossy(&text_buf[rel_s..rel_e]).into_owned(),
                            ));
                            masked_raw.push_str(&token);
                            raw_cur = rel_e;
                        }
                        idx += 1;
                    }
                    masked_raw.push_str(&String::from_utf8_lossy(&text_buf[raw_cur..]));
                    std::borrow::Cow::Owned(masked_raw)
                } else {
                    std::borrow::Cow::Borrowed(raw_lossy.as_ref())
                };
                let mut prefixed_for_err = Vec::with_capacity(prefix.len() + effective_raw.len());
                prefixed_for_err.extend_from_slice(prefix.as_bytes());
                prefixed_for_err.extend_from_slice(effective_raw.as_bytes());
                let mut rendered_piece =
                    if assert_r4_clean_decoded_cell_inner_with_origin(&prefixed_for_err, depth, false, from_json_value)
                        .is_err()
                    {
                        let prefixed_raw = format!("{prefix}{effective_raw}");
                        let sanitized = sanitize_string_r4_inner_with_origin(&prefixed_raw, depth + 1, from_json_value);
                        strip_or_unwrap_json_prefix(&sanitized, prefix, &effective_raw)
                    } else {
                        let decoded = unescape_html_entities(&prefixed_for_err);
                        let decoded_str = String::from_utf8_lossy(&decoded);
                        let dec_prefix = "{\"_\":\"";
                        let sanitized = sanitize_string_r4_inner_with_origin(&decoded_str, depth + 1, from_json_value);
                        let raw_dec = unescape_html_entities(effective_raw.as_bytes());
                        let raw_dec_str = String::from_utf8_lossy(&raw_dec);
                        let clean_dec = strip_or_unwrap_json_prefix(&sanitized, dec_prefix, &raw_dec_str);
                        escape_html_text(&clean_dec)
                    };
                for (tok, orig) in clean_placeholders {
                    rendered_piece = rendered_piece.replace(&tok, &orig);
                }
                out.push_str(&rendered_piece);
            }
            text_buf.clear();
            return;
        }
        let mut check_buf = text_buf.clone();
        if flush_html_text_buf_with_origin(&mut check_buf, depth, from_json_value).is_ok() {
            out.push_str(&String::from_utf8_lossy(text_buf));
        } else if assert_r4_clean_decoded_cell_inner_with_origin(text_buf, depth, false, from_json_value).is_err() {
            let raw_str = String::from_utf8_lossy(text_buf);
            let sanitized = sanitize_string_r4_inner_with_origin(&raw_str, depth + 1, from_json_value);
            out.push_str(&sanitized);
        } else {
            let decoded = unescape_html_entities(text_buf);
            let decoded_str = String::from_utf8_lossy(&decoded);
            let sanitized = sanitize_string_r4_inner_with_origin(&decoded_str, depth + 1, from_json_value);
            out.push_str(&escape_html_text(&sanitized));
        }
        text_buf.clear();
    };

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next_lt = find_byte(bytes, i, b'<').unwrap_or(bytes.len());
            if text_buf.is_empty() {
                buf_start = i;
            }
            text_buf.extend_from_slice(&bytes[i..next_lt]);
            i = next_lt;
            continue;
        }

        if bytes[i..].starts_with(b"<!--") {
            flush_text(&mut text_buf, &mut out, buf_start, &mut cross_tracker);
            if let Some(end_pos) = find_ascii_bytes(bytes, i + 4, b"-->") {
                let inner = &bytes[i + 4..end_pos];
                if assert_r4_clean_raw_bytes(inner).is_ok() {
                    out.push_str(&String::from_utf8_lossy(&bytes[i..end_pos + 3]));
                } else {
                    let clean_inner = sanitize_escaped_keymaterial_in_str(&String::from_utf8_lossy(inner));
                    out.push_str("<!--");
                    out.push_str(&clean_inner);
                    out.push_str("-->");
                }
                i = end_pos + 3;
            } else {
                let inner = &bytes[i + 4..];
                if assert_r4_clean_raw_bytes(inner).is_ok() {
                    out.push_str(&String::from_utf8_lossy(&bytes[i..]));
                } else {
                    let clean_inner = sanitize_escaped_keymaterial_in_str(&String::from_utf8_lossy(inner));
                    out.push_str("<!--");
                    out.push_str(&clean_inner);
                }
                i = bytes.len();
            }
            continue;
        }

        if let Some(name_end) = raw_keymaterial_name_end(&lower_bytes, i) {
            let cross_in_json = if pos_in_sorted_ranges(&clean_cross_cell_km_spans, i) {
                false
            } else if !text_buf.is_empty()
                && let (Some(proj), Some(tracker)) = (cross_space_proj.as_ref(), cross_tracker.as_mut())
            {
                tracker.advance_to(proj, buf_start).0
            } else if text_buf.is_empty()
                && let (Some(proj), Some(tracker)) = (cross_space_proj.as_ref(), cross_tracker.as_mut())
            {
                tracker.advance_to(proj, i).0
            } else {
                false
            };
            let decoded_prefix = unescape_html_entities_cow(&text_buf);
            let lower_prefix: Vec<u8> = if cross_in_json {
                let mut v = Vec::with_capacity(7 + decoded_prefix.len());
                v.extend_from_slice(b"{\"_\":\"");
                v.extend_from_slice(&decoded_prefix);
                v[6..].make_ascii_lowercase();
                v
            } else {
                to_ascii_lowercase_vec(&decoded_prefix)
            };
            let mut tracker = JsonContextTracker::with_markdown(false);
            let (in_json_string, _, _, in_nested_json_string) = tracker.advance_to(&lower_prefix, lower_prefix.len());
            let ctx = TagScanContext {
                in_csv_field: false,
                in_json_string,
                in_markdown_json_string: false,
                in_markdown_table_line: false,
                in_double_escaped_json: in_nested_json_string,
                in_nested_json_string,
                allow_double_bs: in_json_string,
                opened_with_u003c: false,
                allow_tsv_tabs: false,
                in_decoded_u0022_json_ctx: false,
            };
            if let Some((_cs, open_end, is_self_closing)) = find_tag_close_quote_aware_cached(
                &lower_bytes,
                name_end,
                TagSyntax::Raw,
                ctx,
                &mut unredacted_close_cache,
            ) {
                let end = if is_self_closing {
                    open_end
                } else if let Some((_cs, close_end)) =
                    find_closing_keymaterial_tag(&lower_bytes, open_end, TagSyntax::Raw, ctx.allow_double_bs)
                {
                    close_end
                } else {
                    open_end
                };
                if in_json_string {
                    if text_buf.is_empty() {
                        buf_start = i;
                    }
                    text_buf.extend_from_slice(&bytes[i..end]);
                } else {
                    flush_text(&mut text_buf, &mut out, buf_start, &mut cross_tracker);
                    let attrs_clean = open_end <= name_end + 1
                        || check_html_tag_attributes_with_depth(&bytes[name_end..open_end - 1], depth).is_ok();
                    if attrs_clean
                        && assert_r4_clean_decoded_cell_inner_with_origin(&bytes[i..end], depth, false, from_json_value)
                            .is_ok()
                    {
                        out.push_str(&String::from_utf8_lossy(&bytes[i..end]));
                    } else {
                        out.push_str("<keyMaterial>[REDACTED]</keyMaterial>");
                    }
                }
                i = end;
            } else {
                if text_buf.is_empty() {
                    buf_start = i;
                }
                text_buf.push(bytes[i]);
                i += 1;
            }
            continue;
        }

        if bytes.get(i + 1) == Some(&b'/') {
            flush_text(&mut text_buf, &mut out, buf_start, &mut cross_tracker);
            if let Some(end) = find_html_open_tag_end(&lower_bytes, i) {
                out.push_str(&String::from_utf8_lossy(&bytes[i..end]));
                i = end;
            } else {
                let tail = &bytes[i..];
                if assert_r4_clean_raw_bytes(tail).is_ok() {
                    out.push_str(&String::from_utf8_lossy(tail));
                } else {
                    out.push_str(&sanitize_escaped_keymaterial_in_str(&String::from_utf8_lossy(tail)));
                }
                i = bytes.len();
            }
            continue;
        }

        if bytes.get(i + 1) == Some(&b'!') {
            flush_text(&mut text_buf, &mut out, buf_start, &mut cross_tracker);
            if let Some(rel) = bytes[i..].iter().position(|&b| b == b'>') {
                out.push_str(&String::from_utf8_lossy(&bytes[i..i + rel + 1]));
                i += rel + 1;
            } else {
                out.push_str(&String::from_utf8_lossy(&bytes[i..]));
                i = bytes.len();
            }
            continue;
        }

        if bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            flush_text(&mut text_buf, &mut out, buf_start, &mut cross_tracker);
            let mut tag_name_end = i + 2;
            while tag_name_end < lower_bytes.len()
                && (lower_bytes[tag_name_end].is_ascii_alphanumeric()
                    || matches!(lower_bytes[tag_name_end], b'-' | b':'))
            {
                tag_name_end += 1;
            }
            let tag_name = &lower_bytes[i + 1..tag_name_end];
            let Some(tag_end) = find_html_open_tag_end(&lower_bytes, i) else {
                let tail = &bytes[i..];
                if assert_r4_clean_raw_bytes(tail).is_ok() {
                    let dec = unescape_html_entities(tail);
                    let allow_html_reentry = dec != tail || tail.contains(&b'\n');
                    if assert_r4_clean_decoded_cell_inner_with_options(
                        &dec,
                        depth + 1,
                        false,
                        from_json_value,
                        allow_html_reentry,
                    )
                    .is_ok()
                    {
                        out.push_str(&String::from_utf8_lossy(tail));
                    } else {
                        let clean_dec = sanitize_string_r4_inner_with_origin(
                            &String::from_utf8_lossy(&dec),
                            depth + 1,
                            from_json_value,
                        );
                        out.push_str(&escape_html_text(&clean_dec));
                    }
                } else {
                    out.push_str(&sanitize_escaped_keymaterial_in_str(&String::from_utf8_lossy(tail)));
                }
                return out;
            };
            if tag_end > tag_name_end + 1
                && check_html_tag_attributes_with_depth(&bytes[tag_name_end..tag_end - 1], depth).is_err()
            {
                out.push_str(&String::from_utf8_lossy(&bytes[i..tag_name_end]));
                out.push_str(&sanitize_html_tag_attributes_r4(
                    &bytes[tag_name_end..tag_end - 1],
                    depth,
                ));
                out.push('>');
            } else {
                out.push_str(&String::from_utf8_lossy(&bytes[i..tag_end]));
            }
            i = tag_end;

            if matches!(tag_name, b"title" | b"textarea") {
                if let Some((close_start, close_end)) = find_html_close_tag(&lower_bytes, i, tag_name) {
                    let decoded = unescape_html_entities(&bytes[i..close_start]);
                    if assert_r4_clean_decoded_cell_inner_with_origin(&decoded, depth + 1, false, from_json_value)
                        .is_ok()
                    {
                        out.push_str(&String::from_utf8_lossy(&bytes[i..close_end]));
                    } else {
                        let clean = sanitize_string_r4_inner_with_origin(
                            &String::from_utf8_lossy(&decoded),
                            depth + 1,
                            from_json_value,
                        );
                        out.push_str(&escape_html_text(&clean));
                        out.push_str(&String::from_utf8_lossy(&bytes[close_start..close_end]));
                    }
                    i = close_end;
                } else {
                    let decoded = unescape_html_entities(&bytes[i..]);
                    if assert_r4_clean_decoded_cell_inner_with_origin(&decoded, depth + 1, false, from_json_value)
                        .is_ok()
                    {
                        out.push_str(&String::from_utf8_lossy(&bytes[i..]));
                    } else {
                        let clean = sanitize_string_r4_inner_with_origin(
                            &String::from_utf8_lossy(&decoded),
                            depth + 1,
                            from_json_value,
                        );
                        out.push_str(&escape_html_text(&clean));
                    }
                    i = bytes.len();
                }
            } else if matches!(tag_name, b"script" | b"style") {
                if let Some((close_start, close_end)) = find_html_close_tag(&lower_bytes, i, tag_name) {
                    if assert_r4_clean_decoded_cell_inner_with_origin(
                        &bytes[i..close_start],
                        depth + 1,
                        false,
                        from_json_value,
                    )
                    .is_ok()
                    {
                        out.push_str(&String::from_utf8_lossy(&bytes[i..close_end]));
                    } else {
                        let clean = sanitize_string_r4_inner_with_origin(
                            &String::from_utf8_lossy(&bytes[i..close_start]),
                            depth + 1,
                            from_json_value,
                        );
                        out.push_str(&clean);
                        out.push_str(&String::from_utf8_lossy(&bytes[close_start..close_end]));
                    }
                    i = close_end;
                } else {
                    if assert_r4_clean_decoded_cell_inner_with_origin(&bytes[i..], depth + 1, false, from_json_value)
                        .is_ok()
                    {
                        out.push_str(&String::from_utf8_lossy(&bytes[i..]));
                    } else {
                        out.push_str(&sanitize_string_r4_inner_with_origin(
                            &String::from_utf8_lossy(&bytes[i..]),
                            depth + 1,
                            from_json_value,
                        ));
                    }
                    i = bytes.len();
                }
            }
            continue;
        }

        if text_buf.is_empty() {
            buf_start = i;
        }
        text_buf.push(bytes[i]);
        i += 1;
    }

    flush_text(&mut text_buf, &mut out, buf_start, &mut cross_tracker);
    out
}
