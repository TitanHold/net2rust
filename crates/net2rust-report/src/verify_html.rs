//! Cross-cell HTML tag masking and HTML document/fragment R4 verification.

use super::*;

pub(crate) fn find_html_open_tag_end_with_skip_bound(lower_bytes: &[u8], pos: usize) -> (Option<usize>, usize) {
    let mut i = pos + 1;
    let mut quote: Option<u8> = None;
    let mut first_barrier: Option<usize> = None;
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
                    return (Some(km_close_end), first_barrier.unwrap_or(km_close_end));
                }
                return (None, first_barrier.unwrap_or(lower_bytes.len()));
            }
            if b == q {
                quote = None;
            }
        } else if matches!(b, b'"' | b'\'') {
            if first_barrier.is_none() {
                first_barrier = Some(i);
            }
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
            if first_barrier.is_none() {
                first_barrier = Some(i);
            }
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
            return (Some(i + 1), first_barrier.unwrap_or(i + 1));
        }
        i += 1;
    }
    (None, first_barrier.unwrap_or(lower_bytes.len()))
}

pub(crate) fn nl_tag_index(tag_name: &[u8]) -> Option<usize> {
    match tag_name {
        b"script" => Some(0),
        b"style" => Some(1),
        b"title" => Some(2),
        b"textarea" => Some(3),
        b"td" => Some(4),
        b"th" => Some(5),
        b"tr" => Some(6),
        b"table" => Some(7),
        _ => None,
    }
}

pub(crate) struct MaskHtmlJsonResult {
    pub(crate) masked: Vec<u8>,
    pub(crate) nl_in_json_str: bool,
    pub(crate) clean_cross_cell_km_spans: Vec<(usize, usize)>,
}

pub(crate) fn mask_html_tags_for_json_scan(bytes: &[u8]) -> Vec<u8> {
    mask_html_tags_for_json_scan_with_options(bytes, false).0
}

pub(crate) fn mask_html_tags_for_json_scan_with_options(
    bytes: &[u8],
    space_inside_json_string: bool,
) -> (Vec<u8>, bool) {
    let res = mask_html_tags_for_json_scan_detailed(bytes, space_inside_json_string);
    (res.masked, res.nl_in_json_str)
}

pub(crate) struct CrossCellSeg {
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) clean_km_spans: Vec<(usize, usize)>,
}

pub(crate) struct CrossCellPlan {
    pub(crate) segs: Vec<CrossCellSeg>,
    pub(crate) has_hazard_at_or_after: Vec<bool>,
    pub(crate) seg_masked: Vec<bool>,
    pub(crate) cur_seg: usize,
}

pub(crate) fn find_next_nl_tag_pos(bytes: &[u8], lower: &[u8], start: usize) -> usize {
    let mut p = start;
    let mut skip_tag_scan_until = start;
    while p < bytes.len() {
        if bytes[p] != b'<' {
            let Some(next_lt) = find_byte(bytes, p, b'<') else {
                return bytes.len();
            };
            p = next_lt;
        }
        if bytes[p..].starts_with(b"<!--") {
            if let Some(end_pos) = find_ascii_bytes(bytes, p + 4, b"-->") {
                p = end_pos + 3;
            } else {
                p += 4;
            }
            continue;
        }
        if raw_keymaterial_name_end(lower, p).is_some() || is_raw_keymaterial_close_at(lower, p) {
            p += 1;
            continue;
        }
        if bytes.get(p + 1) == Some(&b'!') {
            if let Some(gt) = find_byte(bytes, p, b'>') {
                p = gt + 1;
                continue;
            }
            return bytes.len();
        }
        if bytes.get(p + 1) == Some(&b'/') || bytes.get(p + 1).is_some_and(u8::is_ascii_alphabetic) {
            if p < skip_tag_scan_until {
                p += 1;
                continue;
            }
            let name_start = p + 1 + usize::from(bytes.get(p + 1) == Some(&b'/'));
            let mut tag_name_end = name_start;
            while tag_name_end < lower.len()
                && (lower[tag_name_end].is_ascii_alphanumeric() || matches!(lower[tag_name_end], b'-' | b':'))
            {
                tag_name_end += 1;
            }
            let tag_name = &lower[name_start..tag_name_end];
            let (end_opt, skip_until) = find_html_open_tag_end_with_skip_bound(lower, p);
            if let Some(end) = end_opt {
                if nl_tag_index(tag_name).is_some() {
                    return p;
                }
                p = end;
                continue;
            }
            skip_tag_scan_until = skip_tag_scan_until.max(skip_until);
        }
        p += 1;
    }
    bytes.len()
}

pub(crate) fn analyze_cross_cell_segment(
    lower_seg: &[u8],
    seg_offset: usize,
    out_clean: &mut Vec<(usize, usize)>,
) -> (bool, bool) {
    if !contains_ascii_case_insensitive(lower_seg, b"keymaterial") {
        return (false, false);
    }
    let first_open_pos = find_opening_keymaterial_tag(lower_seg, 0, true).map(|m| m.open_start);
    let last_unredacted_close = last_unredacted_closing_km_pos(lower_seg, 0, true);
    let has_orphan_close = last_unredacted_close.is_some()
        && first_open_pos.is_none_or(|fp| slice_contains_closing_keymaterial_tag(&lower_seg[..fp], true).is_some());
    let mut has_hazard = last_unredacted_close.is_some();
    let mut pos = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];
    let mut next_close_cache: [Option<Option<(usize, usize)>>; 2] = [None, None];

    while let Some(m) = find_opening_keymaterial_tag(lower_seg, pos, true) {
        if m.opened_with_u003c {
            has_hazard = true;
            pos = m.after_name;
            continue;
        }
        let ctx = TagScanContext {
            allow_double_bs: true,
            opened_with_u003c: m.opened_with_u003c,
            ..TagScanContext::default()
        };
        let Some((close_start, open_end, is_self_closing)) =
            find_tag_close_quote_aware_cached(lower_seg, m.after_name, m.syntax, ctx, &mut unredacted_close_cache)
        else {
            has_hazard = true;
            break;
        };
        let tag_span = &lower_seg[m.after_name..open_end];
        let attr_has_json_escape = find_ascii_bytes(tag_span, 0, b"\\\"").is_some()
            || find_ascii_bytes(tag_span, 0, b"\\u0022").is_some()
            || find_ascii_bytes(tag_span, 0, b"\\u0027").is_some()
            || find_ascii_bytes(tag_span, 0, b"\\u003c").is_some()
            || find_ascii_bytes(tag_span, 0, b"\\u003e").is_some();
        let attr_has_inner_km = find_ascii_bytes(&lower_seg[m.after_name..close_start], 0, b"keymaterial").is_some()
            && has_unredacted_inner_keymaterial_in_span(lower_seg, m.after_name, close_start, true, ctx);
        if is_self_closing {
            if attr_has_json_escape || attr_has_inner_km {
                has_hazard = true;
            } else if !has_hazard {
                out_clean.push((seg_offset + m.open_start, seg_offset + open_end));
            }
            pos = open_end;
        } else {
            let syn_idx = usize::from(m.syntax == TagSyntax::HtmlEscaped);
            let close_opt = match next_close_cache[syn_idx] {
                Some(None) => None,
                Some(Some((be, ce))) if be >= open_end => Some((be, ce)),
                _ => {
                    let found = find_closing_keymaterial_tag(lower_seg, open_end, m.syntax, true);
                    next_close_cache[syn_idx] = Some(found);
                    found
                }
            };
            if let Some((body_end, close_end)) = close_opt {
                let body_clean = lower_seg[open_end..body_end].trim_ascii() == b"[redacted]";
                if attr_has_json_escape || attr_has_inner_km || !body_clean {
                    has_hazard = true;
                    pos = open_end;
                } else {
                    if !has_hazard {
                        out_clean.push((seg_offset + m.open_start, seg_offset + close_end));
                    }
                    pos = close_end;
                }
            } else {
                has_hazard = true;
                pos = open_end;
            }
        }
    }
    if has_hazard {
        out_clean.clear();
    } else if has_double_encoded_html_syntax(lower_seg) {
        let mut dec = unescape_html_entities(lower_seg);
        dec.make_ascii_lowercase();
        let mut dummy_clean = Vec::new();
        let (dec_hazard, dec_orphan) = analyze_cross_cell_segment(&dec, 0, &mut dummy_clean);
        if dec_hazard {
            out_clean.clear();
            return (true, has_orphan_close || dec_orphan);
        }
    }
    (has_hazard, has_orphan_close)
}

impl CrossCellPlan {
    pub(crate) fn build(bytes: &[u8], lower: &[u8]) -> Option<Self> {
        if !contains_ascii_case_insensitive(lower, b"keymaterial") {
            return None;
        }
        let mut segs = Vec::new();
        let mut seg_hazards = Vec::new();
        let mut seg_orphans = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let seg_end = find_next_nl_tag_pos(bytes, lower, pos);
            let mut clean_km_spans = Vec::new();
            let (has_hazard, has_orphan_close) = if seg_end > pos {
                analyze_cross_cell_segment(&lower[pos..seg_end], pos, &mut clean_km_spans)
            } else {
                (false, false)
            };
            segs.push(CrossCellSeg {
                start: pos,
                end: seg_end,
                clean_km_spans,
            });
            seg_hazards.push(has_hazard);
            seg_orphans.push(has_orphan_close);
            if seg_end >= bytes.len() {
                break;
            }
            let (end_opt, _) = find_html_open_tag_end_with_skip_bound(lower, seg_end);
            pos = end_opt.unwrap_or(seg_end + 1);
        }
        if segs.is_empty() {
            return None;
        }
        let mut has_hazard_at_or_after = vec![false; segs.len()];
        let mut running_hazard = false;
        let mut running_orphan = false;
        for idx in (0..segs.len()).rev() {
            if running_orphan && !segs[idx].clean_km_spans.is_empty() {
                // Keep only closed `[REDACTED]` tags without quote delimiters when an orphan `</keyMaterial>` follows.
                segs[idx].clean_km_spans.retain(|&(s, e)| {
                    let span = &lower[s..e];
                    !span.contains(&b'"')
                        && !span.contains(&b'\'')
                        && find_ascii_bytes(span, 0, b"&quot;").is_none()
                        && find_ascii_bytes(span, 0, b"&apos;").is_none()
                        && find_ascii_bytes(span, 0, b"&#").is_none()
                });
            }
            running_hazard |= seg_hazards[idx];
            has_hazard_at_or_after[idx] = running_hazard;
            running_orphan |= seg_orphans[idx];
        }
        if !has_hazard_at_or_after.first().copied().unwrap_or(false) {
            return None;
        }
        let seg_masked = vec![false; segs.len()];
        Some(Self {
            segs,
            has_hazard_at_or_after,
            seg_masked,
            cur_seg: 0,
        })
    }

    pub(crate) fn advance_to(&mut self, pos: usize) {
        while self.cur_seg < self.segs.len() && self.segs[self.cur_seg].end <= pos {
            self.cur_seg += 1;
        }
    }

    pub(crate) fn has_future_hazard_from(&mut self, pos: usize) -> bool {
        self.advance_to(pos);
        self.has_hazard_at_or_after.get(self.cur_seg).copied().unwrap_or(false)
    }

    pub(crate) fn mask_clean_km_at(&mut self, pos: usize, out: &mut [u8], recorded: &mut Vec<(usize, usize)>) {
        self.advance_to(pos);
        if self.cur_seg < self.segs.len()
            && self.segs[self.cur_seg].start <= pos
            && pos < self.segs[self.cur_seg].end
            && !self.seg_masked[self.cur_seg]
        {
            self.seg_masked[self.cur_seg] = true;
            for &(s, e) in &self.segs[self.cur_seg].clean_km_spans {
                out[s..e].fill(b' ');
                recorded.push((s, e));
            }
        }
    }
}

pub(crate) fn mask_html_tags_for_json_scan_detailed(
    bytes: &[u8],
    space_inside_json_string: bool,
) -> MaskHtmlJsonResult {
    let lower = to_ascii_lowercase_vec(bytes);
    let mut tracker = if has_html_entity_json_delim(&lower) {
        JsonContextTracker::with_html_entities()
    } else {
        JsonContextTracker::with_markdown(false)
    };
    let mut open_nl_tags: Vec<(usize, bool)> = Vec::new();
    let mut open_nl_counts = [0usize; 8];
    let mut crossed_string_start: Option<usize> = None;
    let mut plan = if space_inside_json_string {
        CrossCellPlan::build(bytes, &lower)
    } else {
        None
    };
    let mut clean_cross_cell_km_spans = Vec::new();
    let mut out = bytes.to_vec();
    let mut nl_in_json_str = false;
    let mut i = 0usize;
    let mut skip_tag_scan_until = 0usize;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let Some(next_lt) = find_byte(bytes, i, b'<') else {
                break;
            };
            i = next_lt;
        }
        if bytes[i..].starts_with(b"<!--") {
            if let Some(end_pos) = find_ascii_bytes(bytes, i + 4, b"-->") {
                out[i..end_pos + 3].fill(b' ');
                i = end_pos + 3;
                continue;
            }
            i += 4;
            continue;
        }
        if raw_keymaterial_name_end(&lower, i).is_some() || is_raw_keymaterial_close_at(&lower, i) {
            i += 1;
            continue;
        }
        if bytes.get(i + 1) == Some(&b'/') {
            if i < skip_tag_scan_until {
                i += 1;
                continue;
            }
            let mut tag_name_end = i + 2;
            while tag_name_end < lower.len()
                && (lower[tag_name_end].is_ascii_alphanumeric() || matches!(lower[tag_name_end], b'-' | b':'))
            {
                tag_name_end += 1;
            }
            let tag_name = &lower[i + 2..tag_name_end];
            let (end_opt, skip_until) = find_html_open_tag_end_with_skip_bound(&lower, i);
            if let Some(end) = end_opt {
                let fill = if let Some(nl_idx) = nl_tag_index(tag_name) {
                    let (in_json_string, _, _, _) = tracker.advance_to(&out, i);
                    if !in_json_string {
                        crossed_string_start = None;
                    }
                    let matched_outside_json = if open_nl_counts[nl_idx] == 0 {
                        false
                    } else if let Some(pos) = open_nl_tags.iter().rposition(|&(idx, _)| idx == nl_idx) {
                        let (_, started) = open_nl_tags[pos];
                        for &(popped_idx, _) in &open_nl_tags[pos..] {
                            open_nl_counts[popped_idx] -= 1;
                        }
                        open_nl_tags.truncate(pos);
                        !started
                    } else {
                        false
                    };
                    if in_json_string && (space_inside_json_string || !matched_outside_json) {
                        if matched_outside_json {
                            if space_inside_json_string {
                                if !plan.as_mut().is_some_and(|p| p.has_future_hazard_from(end)) {
                                    if open_nl_tags.is_empty() {
                                        crossed_string_start = None;
                                        out[i..end].fill(b'\n');
                                        i = end;
                                        continue;
                                    }
                                } else if let Some(p) = plan.as_mut() {
                                    p.mask_clean_km_at(end, &mut out, &mut clean_cross_cell_km_spans);
                                }
                            }
                            crossed_string_start = Some(tracker.string_start);
                        }
                        b' '
                    } else {
                        if in_json_string {
                            nl_in_json_str = true;
                        }
                        b'\n'
                    }
                } else {
                    b' '
                };
                out[i..end].fill(fill);
                i = end;
            } else {
                skip_tag_scan_until = skip_tag_scan_until.max(skip_until);
                i += 1;
            }
            continue;
        }
        if bytes.get(i + 1) == Some(&b'!') {
            if let Some(gt) = find_byte(bytes, i, b'>') {
                out[i..gt + 1].fill(b' ');
                i = gt + 1;
            } else {
                break;
            }
            continue;
        }
        if bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            if i < skip_tag_scan_until {
                i += 1;
                continue;
            }
            let mut tag_name_end = i + 2;
            while tag_name_end < lower.len()
                && (lower[tag_name_end].is_ascii_alphanumeric() || matches!(lower[tag_name_end], b'-' | b':'))
            {
                tag_name_end += 1;
            }
            let tag_name = &lower[i + 1..tag_name_end];
            let (end_opt, skip_until) = find_html_open_tag_end_with_skip_bound(&lower, i);
            if let Some(end) = end_opt {
                let fill = if let Some(nl_idx) = nl_tag_index(tag_name) {
                    let (in_json_string, _, _, _) = tracker.advance_to(&out, i);
                    if !in_json_string {
                        crossed_string_start = None;
                    }
                    let is_self_closing = end >= i + 2 && bytes[end - 2] == b'/';
                    if in_json_string && space_inside_json_string && crossed_string_start == Some(tracker.string_start)
                    {
                        if !is_self_closing {
                            open_nl_tags.push((nl_idx, false));
                            open_nl_counts[nl_idx] += 1;
                        }
                        if !plan.as_mut().is_some_and(|p| p.has_future_hazard_from(end)) {
                            crossed_string_start = None;
                            b'\n'
                        } else {
                            if let Some(p) = plan.as_mut() {
                                p.mask_clean_km_at(end, &mut out, &mut clean_cross_cell_km_spans);
                            }
                            b' '
                        }
                    } else {
                        if !is_self_closing {
                            open_nl_tags.push((nl_idx, in_json_string));
                            open_nl_counts[nl_idx] += 1;
                        }
                        if in_json_string { b' ' } else { b'\n' }
                    }
                } else if space_inside_json_string && crossed_string_start.is_some() {
                    let (in_json_string, _, _, _) = tracker.advance_to(&out, i);
                    if !in_json_string {
                        crossed_string_start = None;
                        b' '
                    } else if crossed_string_start == Some(tracker.string_start) {
                        if !plan.as_mut().is_some_and(|p| p.has_future_hazard_from(end)) {
                            crossed_string_start = None;
                            b'\n'
                        } else {
                            if let Some(p) = plan.as_mut() {
                                p.mask_clean_km_at(end, &mut out, &mut clean_cross_cell_km_spans);
                            }
                            b' '
                        }
                    } else {
                        b' '
                    }
                } else {
                    b' '
                };
                out[i..end].fill(fill);
                i = end;
            } else {
                skip_tag_scan_until = skip_tag_scan_until.max(skip_until);
                i += 1;
            }
            continue;
        }
        i += 1;
    }
    MaskHtmlJsonResult {
        masked: out,
        nl_in_json_str,
        clean_cross_cell_km_spans,
    }
}

pub(crate) fn mask_verified_raw_json_html_escaped_tags(raw: &[u8]) -> Option<Vec<u8>> {
    let lower = to_ascii_lowercase_vec(raw);
    let mut tracker = JsonContextTracker::with_markdown(false);
    let mut masked = raw.to_vec();
    let mut changed = false;
    let mut cursor = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];

    while let Some(OpeningTagMatch {
        open_start,
        after_name,
        syntax,
        opened_with_u003c,
    }) = find_opening_keymaterial_tag(&lower, cursor, true)
    {
        let (in_json_string, in_markdown_json_string, in_markdown_table_line, in_nested_json_string) =
            tracker.advance_to(&lower, open_start);
        let has_double_escaped_gap = in_json_string && tracker.mark_double_escaped_gap(&lower, cursor, open_start);
        if (syntax == TagSyntax::HtmlEscaped || (syntax == TagSyntax::Raw && opened_with_u003c)) && in_json_string {
            let in_double_escaped_json = in_markdown_json_string
                || in_nested_json_string
                || has_double_escaped_gap
                || is_double_escaped_tag_open(&lower, open_start);
            let ctx = TagScanContext {
                in_csv_field: false,
                in_json_string,
                in_markdown_json_string,
                in_markdown_table_line,
                in_double_escaped_json,
                in_nested_json_string,
                allow_double_bs: true,
                opened_with_u003c,
                allow_tsv_tabs: false,
                in_decoded_u0022_json_ctx: false,
            };
            if let Some((_cs, open_end, is_self_closing)) =
                find_tag_close_quote_aware_cached(&lower, after_name, syntax, ctx, &mut unredacted_close_cache)
            {
                let span_end = if is_self_closing {
                    Some(open_end)
                } else if let Some((close_start, close_end)) =
                    find_closing_keymaterial_tag(&lower, open_end, syntax, ctx.allow_double_bs)
                {
                    (lower[open_end..close_start].trim_ascii() == b"[redacted]").then_some(close_end)
                } else {
                    None
                };
                if let Some(end) = span_end
                    && !has_double_encoded_html_syntax(&raw[open_start..end])
                    && !has_unredacted_inner_keymaterial_in_span(&lower, after_name, open_end, true, ctx)
                {
                    masked[open_start..end].fill(b'_');
                    changed = true;
                    cursor = end;
                    continue;
                }
            }
        }
        cursor = after_name;
    }

    changed.then_some(masked)
}

pub(crate) fn flush_html_text_buf_with_origin(
    text_buf: &mut Vec<u8>,
    depth: usize,
    from_json_value: bool,
) -> Result<(), ReportError> {
    if !text_buf.is_empty() {
        if contains_ascii_case_insensitive(text_buf, b"\\u0022")
            && !has_double_encoded_html_syntax(text_buf)
            && !has_html_entity_json_delim(text_buf)
            && let Err(err) = assert_r4_clean_decoded_cell_inner_with_origin(text_buf, depth + 1, false, false)
        {
            text_buf.clear();
            return Err(err);
        }
        let decoded = unescape_html_entities_cow(text_buf);
        let check_decoded = |buf: &[u8]| -> Result<(), ReportError> {
            if is_html_document_or_fragment(buf) {
                if depth < MAX_NESTED_JSON_DEPTH {
                    return verify_html_with_embedded_json_with_origin(buf, depth + 1, from_json_value);
                }
                let masked_html = mask_html_tags_for_json_scan(buf);
                return assert_r4_clean_decoded_cell_inner_with_origin(&masked_html, depth, false, from_json_value);
            }
            assert_r4_clean_decoded_cell_inner_with_origin(buf, depth, false, from_json_value)
        };
        let res = match check_decoded(&decoded) {
            Ok(()) => Ok(()),
            Err(err) => {
                if assert_r4_clean_decoded_cell_inner_with_origin(text_buf, depth, false, from_json_value).is_ok()
                    && let Some(masked) = mask_verified_raw_json_html_escaped_tags(text_buf)
                {
                    let masked_decoded = unescape_html_entities(&masked);
                    check_decoded(&masked_decoded).map_err(|_| err)
                } else {
                    Err(err)
                }
            }
        };
        text_buf.clear();
        res?;
    }
    Ok(())
}

pub(crate) fn verify_html_document_or_fragment_with_origin(
    bytes: &[u8],
    depth: usize,
    from_json_value: bool,
) -> Result<(), ReportError> {
    let lower_bytes = to_ascii_lowercase_vec(bytes);
    let mut text_buf = Vec::new();
    let mut i = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];

    while i < bytes.len() {
        if bytes[i] != b'<' {
            let next_lt = find_byte(bytes, i, b'<').unwrap_or(bytes.len());
            text_buf.extend_from_slice(&bytes[i..next_lt]);
            i = next_lt;
            continue;
        }

        if bytes[i..].starts_with(b"<!--") {
            flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)?;
            if let Some(end_pos) = find_ascii_bytes(bytes, i + 4, b"-->") {
                assert_r4_clean_raw_bytes(&bytes[i + 4..end_pos])?;
                i = end_pos + 3;
            } else {
                assert_r4_clean_raw_bytes(&bytes[i + 4..])?;
                i = bytes.len();
            }
            continue;
        }

        if let Some(name_end) = raw_keymaterial_name_end(&lower_bytes, i) {
            let (in_json_string, in_nested_json_string) = if text_buf.is_empty() {
                (false, false)
            } else {
                let decoded_prefix = unescape_html_entities_cow(&text_buf);
                let lower_prefix = to_ascii_lowercase_vec(&decoded_prefix);
                let mut tracker = JsonContextTracker::with_markdown(false);
                let (in_j, _, _, in_nested_j) = tracker.advance_to(&lower_prefix, lower_prefix.len());
                (in_j, in_nested_j)
            };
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
                    text_buf.extend_from_slice(&bytes[i..end]);
                } else {
                    flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)?;
                    if open_end > name_end + 1 {
                        check_html_tag_attributes_with_depth(&bytes[name_end..open_end - 1], depth)?;
                    }
                    assert_r4_clean_decoded_cell_inner_with_origin(&bytes[i..end], depth + 1, false, from_json_value)?;
                }
                i = end;
            } else if !in_json_string {
                flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)?;
                return assert_r4_clean_decoded_cell_inner_with_options(
                    &bytes[i..],
                    depth + 1,
                    false,
                    from_json_value,
                    false,
                );
            } else {
                text_buf.push(bytes[i]);
                i += 1;
            }
            continue;
        }

        if bytes.get(i + 1) == Some(&b'/') {
            flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)?;
            if let Some(end) = find_html_open_tag_end(&lower_bytes, i) {
                i = end;
            } else {
                assert_r4_clean_raw_bytes(&bytes[i..])?;
                i = bytes.len();
            }
            continue;
        }

        if bytes.get(i + 1) == Some(&b'!') {
            flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)?;
            if let Some(gt) = find_byte(bytes, i, b'>') {
                i = gt + 1;
            } else {
                i = bytes.len();
            }
            continue;
        }

        if bytes.get(i + 1).is_some_and(u8::is_ascii_alphabetic) {
            flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)?;
            let mut tag_name_end = i + 2;
            while tag_name_end < lower_bytes.len()
                && (lower_bytes[tag_name_end].is_ascii_alphanumeric()
                    || matches!(lower_bytes[tag_name_end], b'-' | b':'))
            {
                tag_name_end += 1;
            }
            let tag_name = &lower_bytes[i + 1..tag_name_end];
            let Some(tag_end) = find_html_open_tag_end(&lower_bytes, i) else {
                assert_r4_clean_raw_bytes(&bytes[i..])?;
                let dec = unescape_html_entities(&bytes[i..]);
                let allow_html_reentry = dec != bytes[i..] || bytes[i..].contains(&b'\n');
                return assert_r4_clean_decoded_cell_inner_with_options(
                    &dec,
                    depth + 1,
                    false,
                    from_json_value,
                    allow_html_reentry,
                );
            };
            if tag_end > tag_name_end + 1 {
                check_html_tag_attributes_with_depth(&bytes[tag_name_end..tag_end - 1], depth)?;
            }
            i = tag_end;

            if matches!(tag_name, b"title" | b"textarea") {
                if let Some((close_start, close_end)) = find_html_close_tag(&lower_bytes, i, tag_name) {
                    let decoded = unescape_html_entities_cow(&bytes[i..close_start]);
                    assert_r4_clean_decoded_cell_inner_with_origin(&decoded, depth + 1, false, from_json_value)?;
                    i = close_end;
                } else {
                    let decoded = unescape_html_entities_cow(&bytes[i..]);
                    assert_r4_clean_decoded_cell_inner_with_origin(&decoded, depth + 1, false, from_json_value)?;
                    i = bytes.len();
                }
            } else if matches!(tag_name, b"script" | b"style") {
                if let Some((close_start, close_end)) = find_html_close_tag(&lower_bytes, i, tag_name) {
                    assert_r4_clean_decoded_cell_inner_with_origin(
                        &bytes[i..close_start],
                        depth + 1,
                        false,
                        from_json_value,
                    )?;
                    i = close_end;
                } else {
                    assert_r4_clean_decoded_cell_inner_with_origin(&bytes[i..], depth + 1, false, from_json_value)?;
                    i = bytes.len();
                }
            }
            continue;
        }

        text_buf.push(bytes[i]);
        i += 1;
    }

    flush_html_text_buf_with_origin(&mut text_buf, depth, from_json_value)
}

pub(crate) fn assert_r4_clean_raw_bytes(bytes: &[u8]) -> Result<(), ReportError> {
    assert_r4_clean_bytes_with_depth(bytes, false, false, false, 0, false)
}

pub(crate) fn verify_unmasked_broken_json_strings_in_html_with_origin(
    bytes: &[u8],
    _from_json_value: bool,
) -> Result<(), ReportError> {
    let has_u0022 = contains_ascii_case_insensitive(bytes, b"u0022");
    if (!has_u0022 && !bytes.contains(&b'"')) || !contains_ascii_case_insensitive(bytes, b"keymaterial") {
        return Ok(());
    }
    let lower = to_ascii_lowercase_vec(bytes);
    let (single_u0022_json_ctx, double_u0022_json_ctx) = if has_u0022 {
        precompute_u0022_json_ctx(&lower, false, None)
    } else {
        (false, false)
    };
    let mut tracker = JsonContextTracker::with_markdown(false);
    let mut cursor = 0usize;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];
    while let Some(OpeningTagMatch {
        open_start,
        after_name,
        syntax,
        opened_with_u003c,
    }) = find_opening_keymaterial_tag(&lower, cursor, true)
    {
        let (in_json_string, _, _, in_nested_json_string) = tracker.advance_to(&lower, open_start);
        let decoded_u0022_ctx = !in_json_string && (single_u0022_json_ctx || double_u0022_json_ctx);
        if !in_json_string && !decoded_u0022_ctx {
            cursor = after_name;
            continue;
        }
        if is_double_escaped_tag_open(&lower, open_start) && !in_json_string && !double_u0022_json_ctx {
            cursor = after_name;
            continue;
        }
        let has_double_escaped_gap = in_json_string && tracker.mark_double_escaped_gap(&lower, cursor, open_start);
        let effective_in_json_string =
            in_json_string || (decoded_u0022_ctx && (syntax == TagSyntax::HtmlEscaped || opened_with_u003c));
        let in_double_escaped_json = in_nested_json_string
            || has_double_escaped_gap
            || (!in_json_string && double_u0022_json_ctx)
            || (in_json_string && is_double_escaped_tag_open(&lower, open_start));
        let ctx = TagScanContext {
            in_csv_field: false,
            in_json_string: effective_in_json_string,
            in_markdown_json_string: false,
            in_markdown_table_line: false,
            in_double_escaped_json,
            in_nested_json_string,
            allow_double_bs: in_json_string || double_u0022_json_ctx,
            opened_with_u003c,
            allow_tsv_tabs: false,
            in_decoded_u0022_json_ctx: decoded_u0022_ctx,
        };
        let Some((_cs, open_end, is_self_closing)) =
            find_tag_close_quote_aware_cached(&lower, after_name, syntax, ctx, &mut unredacted_close_cache)
        else {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: unclosed <keyMaterial> opening tag detected in exported bytes".to_string(),
            ));
        };
        if is_self_closing {
            cursor = open_end;
            continue;
        }
        let Some((close_start, close_end)) =
            find_closing_keymaterial_tag(&lower, open_end, syntax, ctx.allow_double_bs)
        else {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: truncated unclosed <keyMaterial> value detected in exported bytes".to_string(),
            ));
        };
        if lower[open_end..close_start].trim_ascii() != b"[redacted]" {
            return Err(ReportError::CustodyVerificationFailed(
                "R4 violation: unredacted <keyMaterial> value detected in exported bytes".to_string(),
            ));
        }
        cursor = close_end;
    }
    Ok(())
}

pub(crate) fn verify_html_with_embedded_json_with_origin(
    bytes: &[u8],
    depth: usize,
    from_json_value: bool,
) -> Result<(), ReportError> {
    verify_html_document_or_fragment_with_origin(bytes, depth, from_json_value)?;
    if contains_json_opener_or_html_entity(bytes) || contains_ascii_case_insensitive(bytes, b"u0022") {
        let (mut projected, nl_in_json) = mask_html_tags_for_json_scan_with_options(bytes, false);
        let _ = assert_r4_clean_embedded_json_in_bytes(&mut projected, depth, from_json_value)?;
        verify_unmasked_broken_json_strings_in_html_with_origin(&projected, from_json_value)?;
        if nl_in_json {
            let (mut space_proj, _) = mask_html_tags_for_json_scan_with_options(bytes, true);
            let _ = assert_r4_clean_embedded_json_in_bytes(&mut space_proj, depth, from_json_value)?;
            verify_unmasked_broken_json_strings_in_html_with_origin(&space_proj, from_json_value)?;
            if has_html_entity_json_delim(&space_proj) {
                let mut space_entity_decoded = unescape_html_entities(&space_proj);
                if space_entity_decoded.contains(&b'<') {
                    space_entity_decoded = mask_html_tags_for_json_scan_with_options(&space_entity_decoded, true).0;
                }
                let _ = assert_r4_clean_embedded_json_in_bytes(&mut space_entity_decoded, depth, from_json_value)?;
                verify_unmasked_broken_json_strings_in_html_with_origin(&space_entity_decoded, from_json_value)?;
            }
        }
        if has_html_entity_json_delim(&projected) {
            let mut entity_decoded = unescape_html_entities(&projected);
            let mut dec_nl_in_json = false;
            if entity_decoded.contains(&b'<') {
                let (masked, flag) = mask_html_tags_for_json_scan_with_options(&entity_decoded, false);
                entity_decoded = masked;
                dec_nl_in_json = flag;
            }
            let _ = assert_r4_clean_embedded_json_in_bytes_with_options(
                &mut entity_decoded,
                depth,
                from_json_value,
                false,
            )?;
            verify_unmasked_broken_json_strings_in_html_with_origin(&entity_decoded, from_json_value)?;
            if dec_nl_in_json {
                let raw_dec = unescape_html_entities(&projected);
                let (mut space_dec, _) = mask_html_tags_for_json_scan_with_options(&raw_dec, true);
                let _ = assert_r4_clean_embedded_json_in_bytes(&mut space_dec, depth, from_json_value)?;
                verify_unmasked_broken_json_strings_in_html_with_origin(&space_dec, from_json_value)?;
            }
        }
    }
    Ok(())
}

pub(crate) fn verify_html_with_embedded_json(bytes: &[u8], depth: usize) -> Result<(), ReportError> {
    verify_html_with_embedded_json_with_origin(bytes, depth, false)
}
