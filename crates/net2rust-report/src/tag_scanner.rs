//! Quote-hazard analysis, single-quote breakout checks, and lookahead tag-close scanners.

use super::*;

#[derive(Debug, Clone, Copy)]
pub(crate) enum HtmlBackslashAction {
    Abort,
    Advance(usize),
    QuoteToggle(usize),
    U0022DoubleBsOpen(usize),
}

pub(crate) fn scan_json_string_for_quote_hazard(
    bytes: &[u8],
    quote_pos: usize,
    entity_mode: Option<HtmlQuoteMode>,
    double_bs_u0022: bool,
    stop_on_tsv_tab: bool,
    stop_on_md_pipe: bool,
    stop_on_nl: bool,
) -> Result<(usize, bool), usize> {
    let mut p = quote_pos + 1;
    let mut has_hazard = false;
    while p < bytes.len() {
        let b = bytes[p];
        if b == b'\\' {
            let bs = count_consecutive_backslashes(bytes, p);
            let q = p + bs;
            if bs % 2 == 1 {
                if bytes.get(q) == Some(&b'"') {
                    has_hazard = true;
                    p = q + 1;
                    continue;
                }
                if bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                    has_hazard = true;
                    p = q + 5;
                    continue;
                }
                if matches!(entity_mode, Some(HtmlQuoteMode::SingleEntity))
                    && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027"))
                {
                    has_hazard = true;
                    p = q + 5;
                    continue;
                }
                if stop_on_md_pipe && bytes.get(q) == Some(&b'|') {
                    p = q + 1;
                    continue;
                }
                if q >= bytes.len() {
                    return Err(bytes.len());
                }
                p = q;
                continue;
            }
            if double_bs_u0022 && bs % 4 == 2 {
                if bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                    has_hazard = true;
                    p = q + 5;
                    continue;
                }
                if matches!(entity_mode, Some(HtmlQuoteMode::SingleEntity))
                    && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027"))
                {
                    has_hazard = true;
                    p = q + 5;
                    continue;
                }
            }
            if bytes.get(q) == Some(&b'"') {
                return Ok((q + 1, has_hazard));
            }
            p = q;
        } else if b == b'"' {
            return Ok((p + 1, has_hazard));
        } else if (stop_on_nl && matches!(b, b'\r' | b'\n'))
            || (stop_on_tsv_tab && b == b'\t')
            || (stop_on_md_pipe && b == b'|')
        {
            return Err(p);
        } else if let Some(emode) = entity_mode {
            if b == b'&'
                && let Some((found_mode, len)) = match_html_quote_entity(&bytes[p..])
                && found_mode == emode
            {
                has_hazard = true;
                p += len;
            } else if emode == HtmlQuoteMode::SingleEntity && b == b'\'' {
                has_hazard = true;
                p += 1;
            } else {
                p += 1;
            }
        } else {
            p += 1;
        }
    }
    Err(bytes.len())
}

pub(crate) fn push_json_container_opener(stack: &mut Vec<u8>, b: u8) {
    stack.push(b);
}

pub(crate) fn pop_json_container_closer(stack: &mut Vec<u8>, closer: u8) {
    let want = if closer == b'}' { b'{' } else { b'[' };
    if stack.last() == Some(&want) {
        stack.pop();
    }
}

pub(crate) fn is_uncontained_entity_json_quote_at(bytes: &[u8], pos: usize) -> bool {
    let after = skip_json_ws_forward(bytes, pos + 1);
    if after < bytes.len() && matches!(bytes[after], b',' | b':') {
        let after_delim = skip_json_ws_forward(bytes, after + 1);
        if after_delim < bytes.len()
            && bytes[after_delim] == b'&'
            && matches!(
                match_html_quote_entity(&bytes[after_delim..]),
                Some((HtmlQuoteMode::DoubleEntity, _))
            )
        {
            return true;
        }
    }
    let before = skip_json_ws_backward(bytes, pos);
    if before > 0 && matches!(bytes[before - 1], b',' | b':') {
        let before_delim = skip_json_ws_backward(bytes, before - 1);
        if let Some(q_start) = match_html_double_quote_entity_at_end(&bytes[..before_delim])
            && count_preceding_backslashes(bytes, 0, q_start).is_multiple_of(2)
        {
            return true;
        }
    }
    false
}

pub(crate) fn is_bare_json_delim_quote_at_strict(
    bytes: &[u8],
    pos: usize,
    double_bs_u0022: bool,
    stop_on_tsv_tab: bool,
    stop_on_md_pipe: bool,
    open_containers: &[u8],
) -> bool {
    if bytes.get(pos) != Some(&b'"') || !count_preceding_backslashes(bytes, 0, pos).is_multiple_of(2) {
        return false;
    }
    if !open_containers.is_empty() {
        return !matches!(
            scan_json_string_for_quote_hazard(
                bytes,
                pos,
                None,
                double_bs_u0022,
                stop_on_tsv_tab,
                stop_on_md_pipe,
                false,
            ),
            Ok((_, false))
        );
    }
    let before = skip_json_ws_backward(bytes, pos);
    if before > 0 && matches!(bytes[before - 1], b',' | b':') {
        if let Ok((end, has_hazard)) = scan_json_string_for_quote_hazard(
            bytes,
            pos,
            None,
            double_bs_u0022,
            stop_on_tsv_tab,
            stop_on_md_pipe,
            true,
        ) {
            if has_hazard {
                return true;
            }
            let after_str = skip_json_ws_forward(bytes, end);
            if after_str < bytes.len()
                && (bytes[after_str] == b':'
                    || (bytes[before - 1] == b':' && matches!(bytes[after_str], b',' | b'}' | b']')))
            {
                return true;
            }
        } else {
            return true;
        }
    }
    false
}

pub(crate) fn last_unredacted_closing_km_pos(bytes: &[u8], min_start: usize, allow_double_bs: bool) -> Option<usize> {
    let mut seg_start = min_start;
    let mut search_from = min_start;
    let mut last_unredacted = None;
    while let Some((rel_cs, rel_end)) = slice_contains_closing_keymaterial_tag(&bytes[search_from..], allow_double_bs) {
        let cs = search_from + rel_cs;
        let close_end = search_from + rel_end;
        if !ends_with_gt_redacted(&bytes[seg_start..cs]) {
            last_unredacted = Some(cs);
        }
        seg_start = close_end;
        search_from = close_end;
    }
    last_unredacted
}

#[derive(Clone, Copy, Default)]
pub(crate) struct SingleQuoteSpanSummary {
    pub(crate) scanned_until: usize,
    pub(crate) has_closing_lit_sq: bool,
    pub(crate) last_bare_gt: Option<usize>,
    pub(crate) last_slash_gt: Option<usize>,
}

pub(crate) fn scan_single_quote_span(
    bytes: &[u8],
    start: usize,
    is_html_syntax: bool,
    ctx: TagScanContext,
) -> SingleQuoteSpanSummary {
    let mut p = start;
    let mut last_bare_gt = None;
    let mut last_slash_gt = None;
    while p < bytes.len() {
        if bytes[p] == b'\'' {
            return SingleQuoteSpanSummary {
                scanned_until: p,
                has_closing_lit_sq: true,
                last_bare_gt,
                last_slash_gt,
            };
        }
        if bytes[p] == b'\\' {
            let bs = count_consecutive_backslashes(bytes, p);
            let q = p + bs;
            if ctx.in_json_string && ctx.in_markdown_json_string && bs % 4 == 2 && bytes.get(q) == Some(&b'"') {
                p = q + 1;
                continue;
            }
            if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                p = q + 1;
                continue;
            }
            let u003e = ((ctx.allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u003e"));
            if u003e {
                let tok_start = if bs % 2 == 1 { q - 1 } else { q - 2 };
                let is_sc = if is_html_syntax {
                    preceded_by_html_slash(bytes, start, tok_start, ctx.allow_double_bs)
                } else {
                    preceded_by_slash_token(bytes, start, tok_start, ctx.allow_double_bs)
                };
                if is_sc {
                    last_slash_gt = Some(tok_start);
                } else {
                    last_bare_gt = Some(tok_start);
                }
                p = q + 5;
                continue;
            }
            p = q;
            continue;
        }
        if bytes[p] == b'&' {
            if let Some(gt_len) = match_html_gt_entity(&bytes[p..]) {
                let is_sc = if is_html_syntax {
                    preceded_by_html_slash(bytes, start, p, ctx.allow_double_bs)
                } else {
                    preceded_by_slash_token(bytes, start, p, ctx.allow_double_bs)
                };
                if is_sc {
                    last_slash_gt = Some(p);
                } else {
                    last_bare_gt = Some(p);
                }
                p += gt_len;
                continue;
            }
            if let Some(br_len) = match_html_br_entity(&bytes[p..]) {
                p += br_len;
                continue;
            }
            p += 1;
            continue;
        }
        if bytes[p] == b'<' && bytes[p..].starts_with(b"<br>") {
            p += 4;
            continue;
        }
        if bytes[p] == b'>' {
            let is_sc = if is_html_syntax {
                preceded_by_html_slash(bytes, start, p, ctx.allow_double_bs)
            } else {
                preceded_by_slash_token(bytes, start, p, ctx.allow_double_bs)
            };
            if is_sc {
                last_slash_gt = Some(p);
            } else {
                last_bare_gt = Some(p);
            }
        }
        p += 1;
    }
    SingleQuoteSpanSummary {
        scanned_until: bytes.len(),
        has_closing_lit_sq: false,
        last_bare_gt,
        last_slash_gt,
    }
}

pub(crate) fn double_entity_inner_quote_breaks_out(bytes: &[u8], after_quote: usize, allow_double_bs: bool) -> bool {
    let mut j = after_quote;
    while j < bytes.len() {
        let b = bytes[j];
        if b == b'\\' {
            let bs = count_consecutive_backslashes(bytes, j);
            let q = j + bs;
            if (bs % 2 == 1 || (allow_double_bs && bs % 4 == 2)) && bytes.get(q..q + 5) == Some(b"u003e") {
                return true;
            }
            if (bs % 2 == 1 || (allow_double_bs && bs % 4 == 2))
                && bytes.get(q..q + 5) == Some(b"u003c")
                && (bytes.get(q + 5) == Some(&b'/')
                    || bytes.get(q + 5..q + 11) == Some(b"\\u002f")
                    || bytes.get(q + 5..q + 12) == Some(b"\\\\u002f"))
            {
                return true;
            }
            if bs % 2 == 1
                && bytes.get(q) == Some(&b'&')
                && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[q..])
            {
                j = q + len;
                continue;
            }
            j = q + usize::from(bytes.get(q) == Some(&b'"'));
            continue;
        }
        if b == b'&' {
            if let Some((HtmlQuoteMode::DoubleEntity, _)) = match_html_quote_entity(&bytes[j..]) {
                return false;
            }
            if match_html_gt_entity(&bytes[j..]).is_some() {
                return true;
            }
            if let Some(lt_len) = match_html_lt_entity(&bytes[j..]) {
                let after_lt = &bytes[j + lt_len..];
                if after_lt.starts_with(b"/")
                    || match_html_slash_entity(after_lt).is_some()
                    || after_lt.starts_with(b"\\u002f")
                    || (allow_double_bs && after_lt.starts_with(b"\\\\u002f"))
                {
                    return true;
                }
            }
            j += 1;
            continue;
        }
        if b == b'<' {
            if bytes[j..].starts_with(b"<br>") {
                j += 4;
                continue;
            }
            if is_raw_keymaterial_close_at(bytes, j) {
                return true;
            }
        }
        if b == b'>' {
            return true;
        }
        j += 1;
    }
    true
}

pub(crate) fn classify_html_escaped_backslash(
    bytes: &[u8],
    i: usize,
    after_name: usize,
    in_none_mode: bool,
    in_entity_json_container: bool,
    ctx: TagScanContext,
) -> HtmlBackslashAction {
    let strict_nested = ctx.in_nested_json_string && !ctx.in_markdown_json_string;
    let bs_count = count_consecutive_backslashes(bytes, i);
    let q = i + bs_count;
    if ctx.in_json_string
        && strict_nested
        && bs_count % 4 == 1
        && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022"))
    {
        return HtmlBackslashAction::Abort;
    }
    if ctx.in_json_string
        && strict_nested
        && in_none_mode
        && bs_count % 4 == 2
        && bytes.get(q..q + 5) == Some(b"u0022")
        && is_preceded_by_eq(bytes, after_name, i)
    {
        return HtmlBackslashAction::U0022DoubleBsOpen(q + 5);
    }
    if (ctx.in_json_string || ctx.in_decoded_u0022_json_ctx)
        && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2) || bs_count % 2 == 1)
        && bytes.get(q..q + 5) == Some(b"u0022")
    {
        return HtmlBackslashAction::Abort;
    }
    if ctx.in_json_string && ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
        return HtmlBackslashAction::QuoteToggle(q + 1);
    }
    if (ctx.in_json_string || ((ctx.in_decoded_u0022_json_ctx || in_entity_json_container) && !in_none_mode))
        && !ctx.in_markdown_json_string
        && bs_count % 2 == 1
        && bytes.get(q) == Some(&b'"')
    {
        if ctx.in_csv_field {
            if bytes.get(q + 1) == Some(&b'"') {
                return HtmlBackslashAction::QuoteToggle(q + 2);
            }
            return HtmlBackslashAction::Abort;
        }
        return HtmlBackslashAction::QuoteToggle(q + 1);
    }
    if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
        return HtmlBackslashAction::Advance(q + 1);
    }
    HtmlBackslashAction::Advance(q)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_single_quote_breakout(
    bytes: &[u8],
    after_name: usize,
    tok_pos: usize,
    after_q: usize,
    is_html_syntax: bool,
    is_u0027: bool,
    ctx: TagScanContext,
    single_saw_json_opener: bool,
    single_span: &mut SingleQuoteSpanSummary,
    unredacted_close_cache: &mut [Option<Option<usize>>; 2],
    next_close_cache: &mut Option<(usize, Option<bool>)>,
) -> Option<bool> {
    if tok_pos >= single_span.scanned_until {
        *single_span = scan_single_quote_span(bytes, after_q, is_html_syntax, ctx);
    }
    let has_bare_gt = single_span.last_bare_gt.is_some_and(|p| p >= after_q);
    let has_slash_gt = single_span.last_slash_gt.is_some_and(|p| p >= after_q);
    let cache_slot = &mut unredacted_close_cache[usize::from(ctx.allow_double_bs)];
    let close_km_after = cache_slot
        .get_or_insert_with(|| last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs))
        .is_some_and(|cs| cs >= after_q);
    if !has_bare_gt && !has_slash_gt {
        if let Some(next_is_sc) = scan_next_tag_close_cached(bytes, after_q, is_html_syntax, ctx, next_close_cache) {
            if close_km_after {
                return Some(true);
            }
            if !is_u0027 && next_is_sc {
                return Some(false);
            }
        }
        return None;
    }
    let json_sq_ctx =
        ctx.in_json_string || ctx.in_decoded_u0022_json_ctx || ctx.opened_with_u003c || single_saw_json_opener;
    if is_u0027 && !json_sq_ctx && !close_km_after {
        return None;
    }
    if has_slash_gt && close_km_after {
        return Some(true);
    }
    if has_bare_gt {
        if single_span.has_closing_lit_sq {
            if !is_u0027 && !json_sq_ctx && !close_km_after {
                return None;
            }
            return Some(true);
        }
        return Some(false);
    }
    if close_km_after {
        return Some(true);
    }
    if !single_span.has_closing_lit_sq {
        return Some(false);
    }
    None
}

#[derive(Clone, Copy)]
pub(crate) enum NextTagCloseQuote {
    SingleRaw,
    DoubleRaw,
    DoubleCsv,
    DoubleJson { mod4_3: bool },
    DoubleMarkdownJson,
    HtmlDoubleEntity { escaped_open: bool },
    HtmlSingleEntity,
    U0022 { double_bs: bool },
    U0027 { double_bs: bool },
}

pub(crate) fn scan_next_tag_close_after_q(
    bytes: &[u8],
    after_q: usize,
    is_html_syntax: bool,
    ctx: TagScanContext,
) -> (Option<bool>, usize) {
    let strict_nested = ctx.in_nested_json_string && !ctx.in_markdown_json_string;
    let in_json_or_u0022 = ctx.in_json_string || ctx.in_decoded_u0022_json_ctx;
    let strict_json_u0022 = ctx.in_decoded_u0022_json_ctx || (ctx.in_json_string && ctx.opened_with_u003c);
    let mut p = after_q;
    let mut seen_eq = false;
    let mut first_skipped_eq: Option<usize> = None;
    let mut in_quote: Option<NextTagCloseQuote> = None;
    let allow_double_bs = ctx.allow_double_bs;

    while p < bytes.len() {
        let b = bytes[p];
        if let Some(qmode) = in_quote {
            match qmode {
                NextTagCloseQuote::SingleRaw => {
                    if b == b'\'' {
                        in_quote = None;
                        p += 1;
                    } else if b == b'&'
                        && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[p..])
                    {
                        in_quote = None;
                        p += len;
                    } else if b == b'\\' {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        let u0027_match = bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027"))
                            && (bs % 2 == 1
                                || (ctx.allow_double_bs
                                    && (ctx.in_double_escaped_json || ctx.in_json_string)
                                    && bs % 4 == 2));
                        if u0027_match {
                            in_quote = None;
                            p = q + 5;
                        } else if in_json_or_u0022 || ctx.in_markdown_table_line || ctx.opened_with_u003c {
                            if (strict_nested
                                && bs % 4 == 1
                                && (bytes.get(q) == Some(&b'"')
                                    || bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022"))))
                                || (in_json_or_u0022
                                    && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs % 4 == 2)
                                        || bs % 2 == 1)
                                    && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")))
                            {
                                return (None, first_skipped_eq.unwrap_or(p));
                            } else if ctx.in_json_string
                                && ctx.in_markdown_json_string
                                && bs % 4 == 2
                                && bytes.get(q) == Some(&b'"')
                            {
                                p = q + 1;
                            } else if ctx.in_json_string && bs % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        p = q + 2;
                                    } else {
                                        return (None, first_skipped_eq.unwrap_or(p));
                                    }
                                } else {
                                    p = q + 1;
                                }
                            } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                p = q + 1;
                            } else {
                                p = q;
                            }
                        } else {
                            p = q;
                        }
                    } else if (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                        || (ctx.in_markdown_table_line && b == b'|')
                        || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                        || (ctx.in_markdown_table_line
                            && ctx.in_json_string
                            && b == b'<'
                            && bytes[p..].starts_with(b"<br>"))
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::DoubleRaw => {
                    if b == b'"' {
                        if ctx.in_json_string {
                            return (None, first_skipped_eq.unwrap_or(p));
                        }
                        in_quote = None;
                        p += 1;
                    } else if b == b'\\' && (in_json_or_u0022 || ctx.in_markdown_table_line) {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        if in_json_or_u0022
                            && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                            && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022"))
                        {
                            return (None, first_skipped_eq.unwrap_or(p));
                        } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                            p = q + 1;
                        } else {
                            p = q;
                        }
                    } else if (ctx.in_json_string && matches!(b, b'\r' | b'\n' | b'\t'))
                        || (ctx.in_markdown_table_line && b == b'|')
                        || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::DoubleCsv => {
                    if b == b'"' {
                        if bytes.get(p + 1) == Some(&b'"') {
                            in_quote = None;
                            p += 2;
                        } else {
                            return (None, first_skipped_eq.unwrap_or(p));
                        }
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::DoubleJson { mod4_3 } => {
                    if b == b'\\' {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        let matches_close = if mod4_3 {
                            bs % 4 == 3 && bytes.get(q) == Some(&b'"')
                        } else {
                            bs % 2 == 1 && bytes.get(q) == Some(&b'"')
                        };
                        if (strict_nested
                            && bs % 4 == 1
                            && (bytes.get(q) == Some(&b'"')
                                || bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022"))))
                            || (in_json_or_u0022
                                && (ctx.in_double_escaped_json && ctx.allow_double_bs)
                                && bs % 4 == 2
                                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")))
                        {
                            return (None, first_skipped_eq.unwrap_or(p));
                        } else if matches_close {
                            if ctx.in_csv_field {
                                if bytes.get(q + 1) == Some(&b'"') {
                                    in_quote = None;
                                    p = q + 2;
                                } else {
                                    return (None, first_skipped_eq.unwrap_or(p));
                                }
                            } else {
                                in_quote = None;
                                p = q + 1;
                            }
                        } else if bs % 2 == 1 && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                            if strict_json_u0022 {
                                return (None, first_skipped_eq.unwrap_or(p));
                            }
                            in_quote = None;
                            p = q + 5;
                        } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                            p = q + 1;
                        } else {
                            p = q;
                        }
                    } else if matches!(b, b'"' | b'\t')
                        || (ctx.in_json_string && matches!(b, b'\r' | b'\n'))
                        || (ctx.in_markdown_table_line && (b == b'|' || (b == b'<' && bytes[p..].starts_with(b"<br>"))))
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::DoubleMarkdownJson => {
                    if b == b'\\' {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        if bs % 4 == 2 && bytes.get(q) == Some(&b'"') {
                            in_quote = None;
                            p = q + 1;
                        } else if bs % 4 == 2 && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                            in_quote = None;
                            p = q + 5;
                        } else if bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                            p = q + 1;
                        } else {
                            p = q;
                        }
                    } else if matches!(b, b'"' | b'\r' | b'\n' | b'\t' | b'|')
                        || (b == b'<' && bytes[p..].starts_with(b"<br>"))
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::HtmlDoubleEntity { escaped_open } => {
                    if escaped_open {
                        if b == b'\\' && (in_json_or_u0022 || ctx.in_markdown_table_line) {
                            let bs = count_consecutive_backslashes(bytes, p);
                            let q = p + bs;
                            if in_json_or_u0022
                                && bs % 2 == 1
                                && bytes.get(q) == Some(&b'&')
                                && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[q..])
                            {
                                in_quote = None;
                                p = q + len;
                            } else {
                                match classify_html_escaped_backslash(bytes, p, after_q, false, false, ctx) {
                                    HtmlBackslashAction::Abort => return (None, first_skipped_eq.unwrap_or(p)),
                                    HtmlBackslashAction::QuoteToggle(next)
                                    | HtmlBackslashAction::Advance(next)
                                    | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                        p = next;
                                    }
                                }
                            }
                        } else if (b == b'&'
                            && matches!(
                                match_html_quote_entity(&bytes[p..]),
                                Some((HtmlQuoteMode::DoubleEntity, _))
                            ))
                            || (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && b == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                        {
                            return (None, first_skipped_eq.unwrap_or(p));
                        } else {
                            p += 1;
                        }
                    } else if let Some((HtmlQuoteMode::DoubleEntity, len)) =
                        (b == b'&').then(|| match_html_quote_entity(&bytes[p..])).flatten()
                    {
                        in_quote = None;
                        p += len;
                    } else if b == b'\\' && (in_json_or_u0022 || ctx.in_markdown_table_line) {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        if in_json_or_u0022
                            && bs % 2 == 1
                            && bytes.get(q) == Some(&b'&')
                            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[q..])
                        {
                            p = q + len;
                        } else {
                            match classify_html_escaped_backslash(bytes, p, after_q, false, false, ctx) {
                                HtmlBackslashAction::Abort => return (None, first_skipped_eq.unwrap_or(p)),
                                HtmlBackslashAction::QuoteToggle(next)
                                | HtmlBackslashAction::Advance(next)
                                | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                    p = next;
                                }
                            }
                        }
                    } else if (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                        || (ctx.in_markdown_table_line && b == b'|')
                        || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::HtmlSingleEntity => {
                    if let Some((HtmlQuoteMode::SingleEntity, len)) =
                        (b == b'&').then(|| match_html_quote_entity(&bytes[p..])).flatten()
                    {
                        in_quote = None;
                        p += len;
                    } else if b == b'\\' && (in_json_or_u0022 || ctx.in_markdown_table_line) {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        if (in_json_or_u0022
                            && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                            && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027")))
                            || (ctx.in_json_string
                                && ctx.allow_double_bs
                                && bs % 4 == 2
                                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027")))
                        {
                            return (None, first_skipped_eq.unwrap_or(p));
                        }
                        match classify_html_escaped_backslash(bytes, p, after_q, false, false, ctx) {
                            HtmlBackslashAction::Abort => return (None, first_skipped_eq.unwrap_or(p)),
                            HtmlBackslashAction::QuoteToggle(next)
                            | HtmlBackslashAction::Advance(next)
                            | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                p = next;
                            }
                        }
                    } else if (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                        || ((ctx.in_json_string || !ctx.in_csv_field) && b == b'\'')
                        || (ctx.in_markdown_table_line && b == b'|')
                        || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::U0022 { double_bs } => {
                    if b == b'\\' {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        if strict_nested
                            && bs % 4 == 1
                            && (bytes.get(q) == Some(&b'"')
                                || bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")))
                        {
                            return (None, first_skipped_eq.unwrap_or(p));
                        } else if !double_bs {
                            if bs % 2 == 1 && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                                if in_json_or_u0022 {
                                    return (None, first_skipped_eq.unwrap_or(p));
                                }
                                in_quote = None;
                                p = q + 5;
                            } else if bs % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        in_quote = None;
                                        p = q + 2;
                                    } else {
                                        return (None, first_skipped_eq.unwrap_or(p));
                                    }
                                } else {
                                    in_quote = None;
                                    p = q + 1;
                                }
                            } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                p = q + 1;
                            } else {
                                p = q;
                            }
                        } else if bs % 4 == 2 && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                            if in_json_or_u0022 && ctx.in_double_escaped_json && ctx.allow_double_bs {
                                return (None, first_skipped_eq.unwrap_or(p));
                            }
                            in_quote = None;
                            p = q + 5;
                        } else if ctx.in_markdown_json_string && bs % 4 == 2 && bytes.get(q) == Some(&b'"') {
                            in_quote = None;
                            p = q + 1;
                        } else if !ctx.in_markdown_json_string && bs % 4 == 3 && bytes.get(q) == Some(&b'"') {
                            if ctx.in_csv_field {
                                if bytes.get(q + 1) == Some(&b'"') {
                                    in_quote = None;
                                    p = q + 2;
                                } else {
                                    return (None, first_skipped_eq.unwrap_or(p));
                                }
                            } else {
                                in_quote = None;
                                p = q + 1;
                            }
                        } else if !ctx.in_markdown_json_string && bs % 4 == 2 && bytes.get(q) == Some(&b'"') {
                            return (None, first_skipped_eq.unwrap_or(p));
                        } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                            p = q + 1;
                        } else {
                            p = q;
                        }
                    } else if (!double_bs && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                        || (double_bs
                            && (matches!(b, b'"' | b'\t') || (ctx.in_json_string && matches!(b, b'\r' | b'\n'))))
                        || (ctx.in_markdown_table_line && (b == b'|' || (b == b'<' && bytes[p..].starts_with(b"<br>"))))
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
                NextTagCloseQuote::U0027 { double_bs } => {
                    if b == b'\'' {
                        in_quote = None;
                        p += 1;
                    } else if b == b'&'
                        && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[p..])
                    {
                        in_quote = None;
                        p += len;
                    } else if b == b'\\' {
                        let bs = count_consecutive_backslashes(bytes, p);
                        let q = p + bs;
                        let ok_bs = if double_bs { bs % 4 == 2 } else { bs % 2 == 1 };
                        if ok_bs && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027")) {
                            in_quote = None;
                            p = q + 5;
                        } else if (strict_nested
                            && bs % 4 == 1
                            && (bytes.get(q) == Some(&b'"')
                                || bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022"))))
                            || (in_json_or_u0022
                                && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")))
                        {
                            return (None, first_skipped_eq.unwrap_or(p));
                        } else if double_bs {
                            if ctx.in_markdown_json_string && bs % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                p = q + 1;
                            } else if !ctx.in_markdown_json_string && bs % 4 == 3 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        p = q + 2;
                                    } else {
                                        return (None, first_skipped_eq.unwrap_or(p));
                                    }
                                } else {
                                    p = q + 1;
                                }
                            } else if !ctx.in_markdown_json_string && bs % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                return (None, first_skipped_eq.unwrap_or(p));
                            } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                p = q + 1;
                            } else {
                                p = q;
                            }
                        } else if bs % 2 == 1 && bytes.get(q) == Some(&b'"') {
                            if ctx.in_csv_field {
                                if bytes.get(q + 1) == Some(&b'"') {
                                    p = q + 2;
                                } else {
                                    return (None, first_skipped_eq.unwrap_or(p));
                                }
                            } else {
                                p = q + 1;
                            }
                        } else if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                            p = q + 1;
                        } else {
                            p = q;
                        }
                    } else if (if is_html_syntax {
                        ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t')
                    } else {
                        matches!(b, b'"' | b'\r' | b'\n' | b'\t')
                    }) || (ctx.in_markdown_table_line
                        && (b == b'|' || (b == b'<' && bytes[p..].starts_with(b"<br>"))))
                        || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                    {
                        return (None, first_skipped_eq.unwrap_or(p));
                    } else {
                        p += 1;
                    }
                }
            }
            continue;
        }

        if b == b'=' {
            seen_eq = true;
            p += 1;
            continue;
        }
        if b.is_ascii_whitespace() {
            p += 1;
            continue;
        }
        if b == b'\'' {
            if seen_eq {
                first_skipped_eq.get_or_insert(p);
                in_quote = Some(NextTagCloseQuote::SingleRaw);
                seen_eq = false;
                p += 1;
                continue;
            }
            return (None, first_skipped_eq.unwrap_or(p));
        }
        if b == b'"' {
            if seen_eq {
                if ctx.in_csv_field {
                    if bytes[p..].starts_with(b"\"\"\"\"") {
                        seen_eq = false;
                        p += 4;
                        continue;
                    } else if bytes.get(p + 1) == Some(&b'"') {
                        first_skipped_eq.get_or_insert(p);
                        in_quote = Some(NextTagCloseQuote::DoubleCsv);
                        seen_eq = false;
                        p += 2;
                        continue;
                    }
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                if ctx.in_json_string {
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                first_skipped_eq.get_or_insert(p);
                in_quote = Some(NextTagCloseQuote::DoubleRaw);
                seen_eq = false;
                p += 1;
                continue;
            }
            return (None, first_skipped_eq.unwrap_or(p));
        }
        if b == b'\\' {
            let bs = count_consecutive_backslashes(bytes, p);
            let q = p + bs;
            if ((allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u003e"))
            {
                let tok_start = if bs % 2 == 1 { q - 1 } else { q - 2 };
                let is_sc = if is_html_syntax {
                    preceded_by_html_slash(bytes, after_q, tok_start, allow_double_bs)
                } else {
                    preceded_by_slash_token(bytes, after_q, tok_start, allow_double_bs)
                };
                return (Some(is_sc), first_skipped_eq.unwrap_or(tok_start));
            }
            if bs % 2 == 1 && bytes.get(q) == Some(&b'"') {
                if strict_nested && bs % 4 == 1 {
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                if !ctx.in_csv_field && !in_json_or_u0022 && bytes.get(q + 1) == Some(&b'"') && seen_eq {
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                if in_json_or_u0022 || ctx.opened_with_u003c || (ctx.in_csv_field && ctx.in_json_string) {
                    if seen_eq {
                        first_skipped_eq.get_or_insert(p);
                        if ctx.in_csv_field && ctx.in_json_string && bytes.get(q + 1) == Some(&b'"') {
                            in_quote = Some(NextTagCloseQuote::DoubleJson { mod4_3: false });
                            seen_eq = false;
                            p = q + 2;
                            continue;
                        }
                        if in_json_or_u0022
                            && ctx.in_double_escaped_json
                            && !ctx.in_markdown_json_string
                            && !ctx.in_csv_field
                            && bs % 4 == 3
                        {
                            in_quote = Some(NextTagCloseQuote::U0022 { double_bs: true });
                        } else if in_json_or_u0022 {
                            let mod4_3 = ctx.in_double_escaped_json && !ctx.in_markdown_json_string && bs % 4 == 3;
                            in_quote = Some(NextTagCloseQuote::DoubleJson { mod4_3 });
                        } else {
                            in_quote = Some(NextTagCloseQuote::U0022 { double_bs: false });
                        }
                        seen_eq = false;
                        p = q + 1;
                        continue;
                    }
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                p = q;
                continue;
            }
            if bs % 2 == 1
                && bytes.get(q) == Some(&b'&')
                && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[q..])
            {
                if strict_nested && bs % 4 == 1 {
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                if in_json_or_u0022 {
                    if seen_eq {
                        first_skipped_eq.get_or_insert(p);
                        in_quote = Some(NextTagCloseQuote::HtmlDoubleEntity { escaped_open: true });
                        seen_eq = false;
                        p = q + len;
                        continue;
                    }
                    return (None, first_skipped_eq.unwrap_or(p));
                }
            }
            if ctx.in_markdown_json_string
                && bs % 4 == 2
                && bytes.get(q) == Some(&b'"')
                && bytes.get(q + 1) != Some(&b'"')
                && seen_eq
            {
                first_skipped_eq.get_or_insert(p);
                in_quote = Some(NextTagCloseQuote::DoubleMarkdownJson);
                seen_eq = false;
                p = q + 1;
                continue;
            }
            if ctx.in_markdown_table_line && bs % 2 == 1 && bytes.get(q) == Some(&b'|') {
                seen_eq = false;
                p = q + 1;
                continue;
            }
            if ((allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022"))
            {
                if (strict_nested && bs % 2 == 1)
                    || (in_json_or_u0022
                        && (bs % 2 == 1 || (ctx.in_double_escaped_json && ctx.allow_double_bs && bs % 4 == 2)))
                {
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                if seen_eq {
                    first_skipped_eq.get_or_insert(p);
                    in_quote = Some(NextTagCloseQuote::U0022 { double_bs: bs % 4 == 2 });
                    seen_eq = false;
                    p = q + 5;
                    continue;
                }
                return (None, first_skipped_eq.unwrap_or(p));
            }
            if ((allow_double_bs && bs % 4 == 2) || bs % 2 == 1)
                && bytes.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0027"))
            {
                if seen_eq {
                    first_skipped_eq.get_or_insert(p);
                    in_quote = Some(NextTagCloseQuote::U0027 { double_bs: bs % 4 == 2 });
                    seen_eq = false;
                    p = q + 5;
                    continue;
                }
                return (None, first_skipped_eq.unwrap_or(p));
            }
            seen_eq = false;
            p = q;
            continue;
        }
        if b == b'&' {
            if let Some((qmode, len)) = match_html_quote_entity(&bytes[p..]) {
                if seen_eq {
                    first_skipped_eq.get_or_insert(p);
                    in_quote = Some(match qmode {
                        HtmlQuoteMode::DoubleEntity => NextTagCloseQuote::HtmlDoubleEntity { escaped_open: false },
                        HtmlQuoteMode::SingleEntity => NextTagCloseQuote::HtmlSingleEntity,
                        _ => unreachable!(),
                    });
                    seen_eq = false;
                    p += len;
                    continue;
                }
                if qmode == HtmlQuoteMode::DoubleEntity {
                    return (None, first_skipped_eq.unwrap_or(p));
                }
                p += len;
                continue;
            }
            if is_html_syntax && match_html_gt_entity(&bytes[p..]).is_some() {
                let is_sc = preceded_by_html_slash(bytes, after_q, p, allow_double_bs);
                return (Some(is_sc), first_skipped_eq.unwrap_or(p));
            }
        }
        if b == b'<' && bytes[p..].starts_with(b"<br>") {
            if ctx.in_markdown_table_line && ctx.in_json_string {
                return (None, first_skipped_eq.unwrap_or(p));
            }
            seen_eq = false;
            p += 4;
            continue;
        }
        if is_html_syntax
            && b == b'&'
            && let Some(br_len) = match_html_br_entity(&bytes[p..])
        {
            if ctx.in_markdown_table_line && ctx.in_json_string {
                return (None, first_skipped_eq.unwrap_or(p));
            }
            seen_eq = false;
            p += br_len;
            continue;
        }
        if b == b'>' {
            let is_sc = if is_html_syntax {
                preceded_by_html_slash(bytes, after_q, p, allow_double_bs)
            } else {
                preceded_by_slash_token(bytes, after_q, p, allow_double_bs)
            };
            return (Some(is_sc), first_skipped_eq.unwrap_or(p));
        }
        if (ctx.in_markdown_table_line && b == b'|')
            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
            || (ctx.in_json_string && matches!(b, b'\r' | b'\n' | b'\t'))
        {
            return (None, first_skipped_eq.unwrap_or(p));
        }
        seen_eq = false;
        p += 1;
    }
    (None, first_skipped_eq.unwrap_or(bytes.len()))
}

pub(crate) fn scan_next_tag_close_cached(
    bytes: &[u8],
    after_q: usize,
    is_html_syntax: bool,
    ctx: TagScanContext,
    next_close_cache: &mut Option<(usize, Option<bool>)>,
) -> Option<bool> {
    if let Some((safe_until, cached)) = *next_close_cache
        && after_q < safe_until
    {
        return cached;
    }
    let (res, safe_until) = scan_next_tag_close_after_q(bytes, after_q, is_html_syntax, ctx);
    *next_close_cache = Some((safe_until, res));
    res
}

pub(crate) fn u0027_quote_close_breaks_out(
    bytes: &[u8],
    after_name: usize,
    after_q: usize,
    is_html_syntax: bool,
    ctx: TagScanContext,
    unredacted_close_cache: &mut [Option<Option<usize>>; 2],
    next_close_cache: &mut Option<(usize, Option<bool>)>,
) -> bool {
    let cache_slot = &mut unredacted_close_cache[usize::from(ctx.allow_double_bs)];
    let close_km_after = cache_slot
        .get_or_insert_with(|| last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs))
        .is_some_and(|cs| cs >= after_q);
    if !close_km_after {
        return false;
    }
    scan_next_tag_close_cached(bytes, after_q, is_html_syntax, ctx, next_close_cache).is_some()
}

pub(crate) fn find_tag_close_quote_aware(
    bytes: &[u8],
    after_name: usize,
    syntax: TagSyntax,
    ctx: TagScanContext,
) -> Option<(usize, usize, bool)> {
    let mut cache = [None, None];
    find_tag_close_quote_aware_cached(bytes, after_name, syntax, ctx, &mut cache)
}
