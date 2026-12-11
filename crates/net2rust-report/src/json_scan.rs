//! Forward/backward JSON token, quote, and container scanning plus substring masking.

use serde_json::Value;

use super::*;

#[inline]
pub(crate) fn to_ascii_lowercase_vec(bytes: &[u8]) -> Vec<u8> {
    let mut out = bytes.to_vec();
    out.make_ascii_lowercase();
    out
}

#[inline]
pub(crate) fn find_byte(haystack: &[u8], start: usize, needle: u8) -> Option<usize> {
    let mut p = start;
    while p < haystack.len() {
        if haystack[p] == needle {
            return Some(p);
        }
        p += 1;
    }
    None
}

#[inline]
pub(crate) fn starts_raw_json_container(bytes: &[u8], pos: usize) -> bool {
    let opener = bytes[pos];
    let mut k = pos + 1;
    while k < bytes.len() && matches!(bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
        k += 1;
    }
    let Some(&next) = bytes.get(k) else {
        return false;
    };
    match opener {
        b'{' => matches!(next, b'}' | b'"'),
        b'[' => matches!(
            next,
            b']' | b'"' | b'{' | b'[' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'
        ),
        _ => false,
    }
}

pub(crate) fn contains_keymaterial_word(s: &str) -> bool {
    contains_ascii_case_insensitive(s.as_bytes(), b"keymaterial")
}

pub(crate) fn unique_json_marker_prefix(s: &str) -> String {
    let mut nonce = 0usize;
    loop {
        let candidate = format!("__GUAPJSON{nonce}_");
        if !s.contains(&candidate) {
            return candidate;
        }
        nonce += 1;
    }
}

pub(crate) fn json_span_has_quote_parity_hazard(span: &[u8]) -> bool {
    if span.contains(&b'\'')
        || find_ascii_bytes(span, 0, b"\\\"").is_some()
        || contains_ascii_case_insensitive(span, b"u0022")
        || contains_ascii_case_insensitive(span, b"u0027")
    {
        return true;
    }
    if span.contains(&b'&') {
        for i in 0..span.len() {
            if span[i] == b'&' && match_html_quote_entity(&span[i..]).is_some() {
                return true;
            }
        }
    }
    false
}

pub(crate) fn skip_excess_json_openers(bytes: &[u8], idx: usize) -> Option<usize> {
    let mut p = idx;
    let mut openers = 0usize;
    while p < bytes.len() && matches!(bytes[p], b'{' | b'[' | b' ' | b'\t' | b'\r' | b'\n') {
        if matches!(bytes[p], b'{' | b'[') {
            openers += 1;
        }
        p += 1;
    }
    if openers <= 128 {
        return None;
    }
    let mut rem = 127usize;
    let mut q = p;
    while q > idx && rem > 0 {
        q -= 1;
        if matches!(bytes[q], b'{' | b'[') {
            rem -= 1;
        }
    }
    (q > idx).then_some(q)
}

pub(crate) fn is_serde_json_recursion_limit_err(e: &serde_json::Error) -> bool {
    e.is_syntax() && e.to_string().starts_with("recursion limit exceeded")
}

pub(crate) fn compute_too_deep_json_openers(bytes: &[u8], start: usize) -> Vec<bool> {
    let mut too_deep = vec![false; bytes.len()];
    // (open_pos, opener_byte, max_child_depth)
    let mut stack: Vec<(usize, u8, usize)> = Vec::new();
    let mut open_counts = [0usize; 2]; // [0]: '{', [1]: '['
    let mut p = start;
    while p < bytes.len() {
        match bytes[p] {
            b'"' => {
                let mut q = p + 1;
                let mut closed = false;
                while q < bytes.len() {
                    let b = bytes[q];
                    if b == b'\\' {
                        if q + 1 >= bytes.len() {
                            break;
                        }
                        q += 2;
                    } else if b == b'"' {
                        q += 1;
                        closed = true;
                        break;
                    } else if matches!(b, b'\r' | b'\n' | b'\t') {
                        break;
                    } else {
                        q += 1;
                    }
                }
                p = if closed { q } else { p + 1 };
            }
            b'{' | b'[' => {
                let idx = usize::from(bytes[p] == b'[');
                open_counts[idx] += 1;
                stack.push((p, bytes[p], 0));
                p += 1;
            }
            b'}' | b']' => {
                let want = if bytes[p] == b'}' { b'{' } else { b'[' };
                let want_idx = usize::from(want == b'[');
                if open_counts[want_idx] > 0
                    && let Some(match_idx) = stack.iter().rposition(|&(_, op, _)| op == want)
                {
                    while stack.len() > match_idx + 1 {
                        if let Some((unclosed_pos, unclosed_op, unclosed_child)) = stack.pop() {
                            open_counts[usize::from(unclosed_op == b'[')] -= 1;
                            let d = 1 + unclosed_child;
                            if d >= 128 {
                                too_deep[unclosed_pos] = true;
                            }
                            if let Some((_, _, pm)) = stack.last_mut() {
                                *pm = (*pm).max(d);
                            }
                        }
                    }
                    if let Some((open_pos, op, max_child)) = stack.pop() {
                        open_counts[usize::from(op == b'[')] -= 1;
                        let my_depth = 1 + max_child;
                        if my_depth >= 128 {
                            too_deep[open_pos] = true;
                        }
                        if let Some((_, _, pm)) = stack.last_mut() {
                            *pm = (*pm).max(my_depth);
                        }
                    }
                }
                p += 1;
            }
            _ => p += 1,
        }
    }
    while let Some((open_pos, _, max_child)) = stack.pop() {
        let my_depth = 1 + max_child;
        if my_depth >= 128 {
            too_deep[open_pos] = true;
        }
        if let Some((_, _, pm)) = stack.last_mut() {
            *pm = (*pm).max(my_depth);
        }
    }
    too_deep
}

pub(crate) fn raw_json_span_has_u0027_apos_km_leak(span: &[u8]) -> bool {
    if !contains_ascii_case_insensitive(span, b"keymaterial") || !contains_ascii_case_insensitive(span, b"\\u0027") {
        return false;
    }
    let lower = to_ascii_lowercase_vec(span);
    if last_unredacted_closing_km_pos(&lower, 0, true).is_none() {
        return false;
    }
    let mut cache = [None, None];
    let mut pos = 0usize;
    while let Some(m) = find_opening_keymaterial_tag(&lower, pos, true) {
        let ctx = TagScanContext {
            allow_double_bs: true,
            opened_with_u003c: m.opened_with_u003c,
            ..TagScanContext::default()
        };
        if let Some((_cs, open_end, _sc)) =
            find_tag_close_quote_aware_cached(&lower, m.after_name, m.syntax, ctx, &mut cache)
        {
            if find_ascii_bytes(&lower[m.after_name..open_end], 0, b"\\u0027").is_some()
                && cache[1]
                    .get_or_insert_with(|| last_unredacted_closing_km_pos(&lower, m.after_name, true))
                    .is_some_and(|cs| cs >= open_end)
            {
                return true;
            }
            pos = open_end;
        } else {
            return true;
        }
    }
    false
}

pub(crate) fn compute_open_keymaterial_tag_ranges(bytes: &[u8], _from_json_value: bool) -> Vec<(usize, usize)> {
    if !contains_ascii_case_insensitive(bytes, b"keymaterial") {
        return Vec::new();
    }
    let lower = to_ascii_lowercase_vec(bytes);
    let Some(first_open) = find_opening_keymaterial_tag(&lower, 0, true) else {
        return Vec::new();
    };
    if !bytes[first_open.after_name..].contains(&b'{') && !bytes[first_open.after_name..].contains(&b'[') {
        return Vec::new();
    }
    let html_json_lower: std::borrow::Cow<'_, [u8]> = if is_html_document_or_fragment(bytes) {
        std::borrow::Cow::Owned(mask_html_tags_for_json_scan(&lower))
    } else {
        std::borrow::Cow::Borrowed(&lower)
    };
    let mut json_tracker = if has_html_entity_json_delim(&html_json_lower) {
        JsonContextTracker::with_html_entities()
    } else {
        JsonContextTracker::with_markdown(false)
    };
    let has_u0022 = contains_ascii_case_insensitive(&html_json_lower, b"u0022");
    let (single_u0022_json_ctx, double_u0022_json_ctx) = if has_u0022 {
        precompute_u0022_json_ctx(&html_json_lower, false, None)
    } else {
        (false, false)
    };
    let mut ranges = Vec::new();
    let mut pos = 0usize;
    let mut next_open = Some(first_open);
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];
    while let Some(open) = next_open
        .take()
        .or_else(|| find_opening_keymaterial_tag(&lower, pos, true))
    {
        let (in_json_string, in_markdown_json_string, in_markdown_table_line, in_nested_json_string) =
            json_tracker.advance_to(&html_json_lower, open.open_start);
        let has_double_escaped_gap =
            in_json_string && json_tracker.mark_double_escaped_gap(&html_json_lower, pos, open.open_start);
        let decoded_u0022_ctx = !in_json_string && (single_u0022_json_ctx || double_u0022_json_ctx);
        let effective_in_json_string =
            in_json_string || (decoded_u0022_ctx && (open.syntax == TagSyntax::HtmlEscaped || open.opened_with_u003c));
        let in_double_escaped_json = in_markdown_json_string
            || in_nested_json_string
            || has_double_escaped_gap
            || (!in_json_string && double_u0022_json_ctx)
            || (in_json_string && is_double_escaped_tag_open(&lower, open.open_start));
        let ctx = TagScanContext {
            in_csv_field: false,
            in_json_string: effective_in_json_string,
            in_markdown_json_string,
            in_markdown_table_line,
            in_double_escaped_json,
            in_nested_json_string,
            allow_double_bs: true,
            opened_with_u003c: open.opened_with_u003c,
            allow_tsv_tabs: true,
            in_decoded_u0022_json_ctx: decoded_u0022_ctx,
        };
        if let Some((_, tag_end, _)) =
            find_tag_close_quote_aware_cached(&lower, open.after_name, open.syntax, ctx, &mut unredacted_close_cache)
        {
            ranges.push((open.after_name, tag_end));
            pos = tag_end;
        } else {
            ranges.push((open.after_name, lower.len()));
            break;
        }
    }
    ranges
}

pub(crate) fn pos_in_sorted_ranges(ranges: &[(usize, usize)], pos: usize) -> bool {
    let idx = ranges.partition_point(|&(start, _)| start <= pos);
    idx > 0 && pos < ranges[idx - 1].1
}

pub(crate) fn sanitize_json_substrings_and_mask(
    s: &str,
    depth: usize,
    from_json_value: bool,
) -> (String, String, Vec<String>) {
    if depth >= MAX_NESTED_JSON_DEPTH || (!s.contains('{') && !s.contains('[')) {
        return (s.to_string(), String::new(), Vec::new());
    }

    let marker_prefix = unique_json_marker_prefix(s);
    let bytes = s.as_bytes();
    let mut open_km_ranges_opt: Option<Vec<(usize, usize)>> = None;
    let mut masked = String::with_capacity(s.len());
    let mut replacements = Vec::new();
    let mut changed_inline = false;
    let mut cursor = 0usize;
    let mut i = 0usize;
    let mut too_deep_openers: Option<Vec<bool>> = None;

    while i < bytes.len() {
        if matches!(bytes[i], b'{' | b'[') && starts_raw_json_container(bytes, i) {
            if too_deep_openers.as_ref().is_some_and(|td| td[i]) {
                i += 1;
                continue;
            }
            let mut stream = serde_json::Deserializer::from_str(&s[i..]).into_iter::<Value>();
            match stream.next() {
                Some(Ok(mut val)) => {
                    let consumed = stream.byte_offset();
                    if consumed > 0 && i + consumed <= bytes.len() {
                        let before = val.clone();
                        sanitize_json_value_r4_inner(&mut val, depth + 1);
                        let rep = if val != before {
                            serde_json::to_string(&val).unwrap_or_else(|_| s[i..i + consumed].to_string())
                        } else {
                            s[i..i + consumed].to_string()
                        };
                        if json_span_has_quote_parity_hazard(&bytes[i..i + consumed]) {
                            let open_km_ranges = open_km_ranges_opt
                                .get_or_insert_with(|| compute_open_keymaterial_tag_ranges(bytes, from_json_value));
                            if pos_in_sorted_ranges(open_km_ranges, i)
                                || (val == before && raw_json_span_has_u0027_apos_km_leak(&bytes[i..i + consumed]))
                            {
                                if val != before {
                                    changed_inline = true;
                                }
                                masked.push_str(&s[cursor..i]);
                                masked.push_str(&rep);
                                i += consumed;
                                cursor = i;
                                continue;
                            }
                        }
                        let idx = replacements.len();
                        let (open_br, close_br) = if bytes[i] == b'{' { ('{', '}') } else { ('[', ']') };
                        replacements.push(rep);
                        masked.push_str(&s[cursor..i]);
                        masked.push(open_br);
                        masked.push_str(&marker_prefix);
                        masked.push_str(&idx.to_string());
                        masked.push_str("__");
                        masked.push(close_br);
                        i += consumed;
                        cursor = i;
                        continue;
                    }
                }
                Some(Err(ref e)) if is_serde_json_recursion_limit_err(e) => {
                    if let Some(next_i) = skip_excess_json_openers(bytes, i) {
                        i = next_i;
                        continue;
                    }
                    let td = too_deep_openers.get_or_insert_with(|| compute_too_deep_json_openers(bytes, i));
                    if td[i] {
                        i += 1;
                        continue;
                    }
                }
                _ => {}
            }
        }
        i += 1;
    }

    if replacements.is_empty() {
        if changed_inline {
            masked.push_str(&s[cursor..]);
            (masked, String::new(), Vec::new())
        } else {
            (s.to_string(), String::new(), Vec::new())
        }
    } else {
        masked.push_str(&s[cursor..]);
        (masked, marker_prefix, replacements)
    }
}

pub(crate) fn restore_json_placeholders(s: &str, marker_prefix: &str, replacements: &[String]) -> String {
    if replacements.is_empty() {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut cursor = 0usize;
    while let Some(rel) = s[cursor..].find(marker_prefix) {
        let start = cursor + rel;
        let idx_start = start + marker_prefix.len();
        if let Some(end_rel) = s[idx_start..].find("__")
            && let Ok(idx) = s[idx_start..idx_start + end_rel].parse::<usize>()
            && let Some(rep) = replacements.get(idx)
        {
            let close_pos = idx_start + end_rel + 2;
            let wrapped = start > cursor
                && matches!(
                    (bytes[start - 1], bytes.get(close_pos).copied()),
                    (b'{', Some(b'}')) | (b'[', Some(b']'))
                );
            if wrapped {
                out.push_str(&s[cursor..start - 1]);
                out.push_str(rep);
                cursor = close_pos + 1;
            } else {
                out.push_str(&s[cursor..start]);
                out.push_str(rep);
                cursor = close_pos;
            }
            continue;
        }
        out.push_str(&s[cursor..idx_start]);
        cursor = idx_start;
    }
    out.push_str(&s[cursor..]);
    out
}

pub(crate) fn extract_keymaterial_prefix(s: &str, open_start: usize, after_name: usize) -> Option<&str> {
    const TAG_LEN: usize = "keymaterial".len();
    if after_name < open_start + TAG_LEN + 2 {
        return None;
    }
    let colon_pos = after_name - TAG_LEN - 1;
    if s.as_bytes().get(colon_pos) != Some(&b':') {
        return None;
    }
    let bytes = s.as_bytes();
    let prefix_start = if bytes[open_start..].starts_with(b"<") {
        open_start + 1
    } else if let Some(lt_len) = match_html_lt_entity(&bytes[open_start..]) {
        open_start + lt_len
    } else if bytes
        .get(open_start..open_start + 7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"\\\\u003c"))
    {
        open_start + 7
    } else if bytes
        .get(open_start..open_start + 6)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"\\u003c"))
    {
        open_start + 6
    } else {
        return None;
    };
    if prefix_start < colon_pos && s.is_char_boundary(prefix_start) && s.is_char_boundary(colon_pos) {
        Some(&s[prefix_start..colon_pos])
    } else {
        None
    }
}

pub(crate) fn is_double_escaped_tag_open(bytes: &[u8], open_start: usize) -> bool {
    bytes
        .get(open_start..open_start + 7)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"\\\\u003c"))
}

#[inline]
pub(crate) fn is_u00_json_ws(s: &[u8]) -> bool {
    s.eq_ignore_ascii_case(b"u0020")
        || s.eq_ignore_ascii_case(b"u0009")
        || s.eq_ignore_ascii_case(b"u000a")
        || s.eq_ignore_ascii_case(b"u000d")
}

pub(crate) fn skip_json_ws_backward(bytes: &[u8], mut p: usize) -> usize {
    while p > 0 {
        if matches!(bytes[p - 1], b' ' | b'\t' | b'\r' | b'\n') {
            p -= 1;
            continue;
        }
        if matches!(bytes[p - 1], b'n' | b'r' | b't') {
            let bs = count_preceding_backslashes(bytes, 0, p - 1);
            if bs % 2 == 1 {
                p -= 2;
                continue;
            }
            if bs % 4 == 2 {
                p -= 3;
                continue;
            }
        }
        if p >= 6 && is_u00_json_ws(&bytes[p - 5..p]) {
            let bs = count_preceding_backslashes(bytes, 0, p - 5);
            if bs % 2 == 1 {
                p -= 6;
                continue;
            }
            if bs % 4 == 2 {
                p -= 7;
                continue;
            }
        }
        break;
    }
    p
}

pub(crate) fn skip_json_ws_forward(bytes: &[u8], mut n: usize) -> usize {
    while n < bytes.len() {
        if matches!(bytes[n], b' ' | b'\t' | b'\r' | b'\n') {
            n += 1;
            continue;
        }
        if bytes[n] == b'\\' {
            let bs = count_consecutive_backslashes(bytes, n);
            if bs == 1 {
                if matches!(bytes.get(n + 1).copied(), Some(b'n' | b'r' | b't')) {
                    n += 2;
                    continue;
                }
                if bytes.get(n + 1..n + 6).is_some_and(is_u00_json_ws) {
                    n += 6;
                    continue;
                }
            } else if bs == 2 {
                if matches!(bytes.get(n + 2).copied(), Some(b'n' | b'r' | b't')) {
                    n += 3;
                    continue;
                }
                if bytes.get(n + 2..n + 7).is_some_and(is_u00_json_ws) {
                    n += 7;
                    continue;
                }
            }
        }
        break;
    }
    n
}

pub(crate) fn ends_with_json_string_quote(slice: &[u8]) -> bool {
    if slice.len() >= 6 && &slice[slice.len() - 5..] == b"u0022" {
        let bs = count_preceding_backslashes(slice, 0, slice.len() - 5);
        return bs % 2 == 1 || bs % 4 == 2;
    }
    if slice.ends_with(b"\"\"") {
        let bs = count_preceding_backslashes(slice, 0, slice.len() - 2);
        if bs % 2 == 1 || bs % 4 == 2 {
            return true;
        }
    }
    if slice.ends_with(b"\"") {
        let bs = count_preceding_backslashes(slice, 0, slice.len() - 1);
        return bs % 2 == 1 || bs % 4 == 2;
    }
    false
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BackwardJsonQuote {
    Raw,
    CsvDoubled,
    SingleEscaped,
    TripleEscaped,
    U0022SingleBs,
    U0022DoubleBs,
    HtmlDoubleEntity,
}

impl BackwardJsonQuote {
    pub(crate) const fn index(self) -> usize {
        match self {
            Self::Raw => 0,
            Self::CsvDoubled => 1,
            Self::SingleEscaped => 2,
            Self::TripleEscaped => 3,
            Self::U0022SingleBs => 4,
            Self::U0022DoubleBs => 5,
            Self::HtmlDoubleEntity => 6,
        }
    }
}

pub(crate) struct JsonContainerMemo {
    pub(crate) raw_bracket_match: Vec<u32>,
    pub(crate) quote_prev: Vec<[u32; 7]>,
    pub(crate) valid_container: Vec<u8>,
    pub(crate) allow_html_entities: bool,
    pub(crate) allow_csv_doubled: bool,
}

impl JsonContainerMemo {
    pub(crate) fn new(len: usize, allow_html_entities: bool, allow_csv_doubled: bool) -> Self {
        Self {
            raw_bracket_match: vec![0; len + 1],
            quote_prev: vec![[0; 7]; len + 1],
            valid_container: vec![0; len + 1],
            allow_html_entities,
            allow_csv_doubled,
        }
    }
}

pub(crate) struct JsonMarkerMemo {
    pub(crate) flags: Vec<u8>,
    pub(crate) container: Option<JsonContainerMemo>,
}

impl JsonMarkerMemo {
    pub(crate) fn new(len: usize) -> Self {
        Self {
            flags: vec![0; len + 1],
            container: None,
        }
    }
}

pub(crate) fn trim_json_ws(slice: &[u8]) -> &[u8] {
    let start = skip_json_ws_forward(slice, 0);
    let end = skip_json_ws_backward(slice, slice.len());
    if start >= end { &[] } else { &slice[start..end] }
}

pub(crate) fn match_html_double_quote_entity_at_end(slice: &[u8]) -> Option<usize> {
    if slice.len() >= 6 && slice[slice.len() - 6..].eq_ignore_ascii_case(b"&quot;") {
        return Some(slice.len() - 6);
    }
    if slice.len() >= 5 && slice[slice.len() - 1] == b';' {
        let search_start = slice.len().saturating_sub(12);
        if let Some(rel_amp) = slice[search_start..].iter().rposition(|&b| b == b'&') {
            let start = search_start + rel_amp;
            if let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&slice[start..])
                && start + len == slice.len()
            {
                return Some(start);
            }
        }
    }
    None
}

pub(crate) fn find_matching_json_container_start_with_csv(
    slice: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> Option<usize> {
    let close = *slice.last()?;
    if !matches!(close, b'}' | b']') {
        return None;
    }
    let mut pos = slice.len() - 1;
    let mut depth = 1usize;
    let mut in_string: Option<BackwardJsonQuote> = None;

    while pos > 0 {
        if let Some(qmode) = in_string {
            if allow_html_entities
                && let Some(q_start) = match_html_double_quote_entity_at_end(&slice[..pos])
                && count_preceding_backslashes(slice, 0, q_start).is_multiple_of(2)
            {
                if qmode == BackwardJsonQuote::HtmlDoubleEntity {
                    in_string = None;
                }
                pos = q_start;
                continue;
            }
            if pos >= 6 && slice[pos - 5..pos].eq_ignore_ascii_case(b"u0022") {
                let bs = count_preceding_backslashes(slice, 0, pos - 5);
                if bs % 4 == 2 {
                    if qmode == BackwardJsonQuote::U0022DoubleBs {
                        in_string = None;
                    }
                    pos -= 7;
                    continue;
                }
                if bs % 2 == 1 {
                    if qmode == BackwardJsonQuote::U0022SingleBs {
                        in_string = None;
                    }
                    pos -= 6;
                    continue;
                }
            }
            if allow_csv_doubled
                && qmode == BackwardJsonQuote::CsvDoubled
                && pos >= 2
                && slice[pos - 2..pos] == *b"\"\""
            {
                let bs = count_preceding_backslashes(slice, 0, pos - 2);
                if bs.is_multiple_of(2) {
                    in_string = None;
                    pos -= 2;
                    continue;
                }
                pos -= bs + 2;
                continue;
            }
            if slice[pos - 1] == b'"' {
                let bs = count_preceding_backslashes(slice, 0, pos - 1);
                match qmode {
                    BackwardJsonQuote::Raw if bs.is_multiple_of(2) => {
                        in_string = None;
                        pos -= 1;
                        continue;
                    }
                    BackwardJsonQuote::CsvDoubled if bs.is_multiple_of(2) => {
                        return None;
                    }
                    BackwardJsonQuote::SingleEscaped if bs % 4 == 1 => {
                        in_string = None;
                        pos -= 2;
                        continue;
                    }
                    BackwardJsonQuote::SingleEscaped if bs.is_multiple_of(2) => {
                        return None;
                    }
                    BackwardJsonQuote::TripleEscaped if bs % 4 == 3 => {
                        in_string = None;
                        pos -= 4;
                        continue;
                    }
                    BackwardJsonQuote::TripleEscaped if bs.is_multiple_of(2) || bs % 4 == 1 => {
                        return None;
                    }
                    _ => {
                        pos -= bs + 1;
                        continue;
                    }
                }
            }
            pos -= 1;
            continue;
        }

        if allow_html_entities
            && let Some(q_start) = match_html_double_quote_entity_at_end(&slice[..pos])
            && count_preceding_backslashes(slice, 0, q_start).is_multiple_of(2)
        {
            in_string = Some(BackwardJsonQuote::HtmlDoubleEntity);
            pos = q_start;
            continue;
        }
        if pos >= 6 && slice[pos - 5..pos].eq_ignore_ascii_case(b"u0022") {
            let bs = count_preceding_backslashes(slice, 0, pos - 5);
            if bs % 4 == 2 {
                in_string = Some(BackwardJsonQuote::U0022DoubleBs);
                pos -= 7;
                continue;
            }
            if bs % 2 == 1 {
                in_string = Some(BackwardJsonQuote::U0022SingleBs);
                pos -= 6;
                continue;
            }
        }
        if allow_csv_doubled && pos >= 2 && slice[pos - 2..pos] == *b"\"\"" {
            let bs = count_preceding_backslashes(slice, 0, pos - 2);
            if bs.is_multiple_of(2) {
                in_string = Some(BackwardJsonQuote::CsvDoubled);
                pos -= 2;
                continue;
            }
        }
        if slice[pos - 1] == b'"' {
            let bs = count_preceding_backslashes(slice, 0, pos - 1);
            if bs.is_multiple_of(2) {
                in_string = Some(BackwardJsonQuote::Raw);
                pos -= 1;
                continue;
            }
            if bs % 4 == 1 {
                in_string = Some(BackwardJsonQuote::SingleEscaped);
                pos -= 2;
                continue;
            }
            if bs % 4 == 3 {
                in_string = Some(BackwardJsonQuote::TripleEscaped);
                pos -= 4;
                continue;
            }
            pos -= bs + 1;
            continue;
        }

        match slice[pos - 1] {
            b'}' | b']' => {
                depth += 1;
                pos -= 1;
            }
            b'{' | b'[' => {
                depth -= 1;
                if depth == 0 {
                    let expected_open = if close == b'}' { b'{' } else { b'[' };
                    return (slice[pos - 1] == expected_open).then_some(pos - 1);
                }
                pos -= 1;
            }
            _ => {
                pos -= 1;
            }
        }
    }
    None
}

pub(crate) fn is_quoted_json_string_token_with_csv(
    slice: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> bool {
    let trimmed = trim_json_ws(slice);
    if trimmed.len() < 2 {
        return false;
    }
    if allow_csv_doubled && trimmed.len() >= 4 && trimmed.starts_with(b"\"\"") && trimmed.ends_with(b"\"\"") {
        let bs = count_preceding_backslashes(trimmed, 0, trimmed.len() - 2);
        if !bs.is_multiple_of(2) {
            return false;
        }
        let mut p = 2usize;
        let end = trimmed.len() - 2;
        while p < end {
            if trimmed[p] == b'\\' {
                let inner_bs = count_consecutive_backslashes(trimmed, p);
                if p + inner_bs + 2 <= end && trimmed[p + inner_bs..p + inner_bs + 2] == *b"\"\"" {
                    if inner_bs.is_multiple_of(2) {
                        return false;
                    }
                    p += inner_bs + 2;
                } else {
                    p += inner_bs;
                }
            } else if trimmed[p] == b'"' {
                return false;
            } else {
                p += 1;
            }
        }
        return true;
    }
    if trimmed.starts_with(b"\"") && trimmed.ends_with(b"\"") {
        let bs = count_preceding_backslashes(trimmed, 0, trimmed.len() - 1);
        return bs.is_multiple_of(2);
    }
    if trimmed.starts_with(b"\\\"") && trimmed.ends_with(b"\\\"") && trimmed.len() >= 4 {
        let bs = count_preceding_backslashes(trimmed, 0, trimmed.len() - 1);
        return bs % 4 == 1;
    }
    if trimmed.starts_with(b"\\\\\\\"") && trimmed.ends_with(b"\\\\\\\"") && trimmed.len() >= 8 {
        let bs = count_preceding_backslashes(trimmed, 0, trimmed.len() - 1);
        return bs % 4 == 3;
    }
    if trimmed.len() >= 12
        && trimmed[..6].eq_ignore_ascii_case(b"\\u0022")
        && trimmed[trimmed.len() - 5..].eq_ignore_ascii_case(b"u0022")
    {
        let bs = count_preceding_backslashes(trimmed, 0, trimmed.len() - 5);
        if bs % 2 == 1 {
            return true;
        }
    }
    if trimmed.len() >= 14
        && trimmed[..7].eq_ignore_ascii_case(b"\\\\u0022")
        && trimmed[trimmed.len() - 5..].eq_ignore_ascii_case(b"u0022")
    {
        let bs = count_preceding_backslashes(trimmed, 0, trimmed.len() - 5);
        if bs % 4 == 2 {
            return true;
        }
    }
    if allow_html_entities
        && trimmed.first() == Some(&b'&')
        && let Some((HtmlQuoteMode::DoubleEntity, open_len)) = match_html_quote_entity(trimmed)
        && let Some(close_start) = match_html_double_quote_entity_at_end(trimmed)
    {
        return close_start >= open_len && count_preceding_backslashes(trimmed, 0, close_start).is_multiple_of(2);
    }
    false
}

pub(crate) fn is_json_number_token(slice: &[u8]) -> bool {
    let Some((&first, rest)) = slice.split_first() else {
        return false;
    };
    let digits = if first == b'-' { rest } else { slice };
    if digits.is_empty() || !digits[0].is_ascii_digit() {
        return false;
    }
    let mut i = 0usize;
    while i < digits.len() && digits[i].is_ascii_digit() {
        i += 1;
    }
    if i < digits.len() && digits[i] == b'.' {
        i += 1;
        let frac_start = i;
        while i < digits.len() && digits[i].is_ascii_digit() {
            i += 1;
        }
        if i == frac_start {
            return false;
        }
    }
    if i < digits.len() && matches!(digits[i], b'e' | b'E') {
        i += 1;
        if i < digits.len() && matches!(digits[i], b'+' | b'-') {
            i += 1;
        }
        let exp_start = i;
        while i < digits.len() && digits[i].is_ascii_digit() {
            i += 1;
        }
        if i == exp_start {
            return false;
        }
    }
    i == digits.len()
}

pub(crate) fn is_json_primitive_or_string_token_with_csv(
    trimmed: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> bool {
    matches!(trimmed, b"true" | b"false" | b"null")
        || is_json_number_token(trimmed)
        || is_quoted_json_string_token_with_csv(trimmed, allow_html_entities, allow_csv_doubled)
}

pub(crate) fn split_top_level_json_items_with_csv(
    inner: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> Option<Vec<&[u8]>> {
    let mut items = Vec::new();
    let mut item_start = 0usize;
    let mut depth = 0usize;
    let mut quote: Option<BackwardJsonQuote> = None;
    let mut i = 0usize;

    while i < inner.len() {
        if let Some(qmode) = quote {
            if allow_html_entities
                && inner[i] == b'&'
                && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&inner[i..])
            {
                if qmode == BackwardJsonQuote::HtmlDoubleEntity {
                    quote = None;
                }
                i += len;
                continue;
            }
            if inner[i] == b'\\' {
                let bs = count_consecutive_backslashes(inner, i);
                let q = i + bs;
                if bs % 4 == 2 && inner.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                    if qmode == BackwardJsonQuote::U0022DoubleBs {
                        quote = None;
                    }
                    i = q + 5;
                    continue;
                }
                if bs % 2 == 1 && inner.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                    if qmode == BackwardJsonQuote::U0022SingleBs {
                        quote = None;
                    }
                    i = q + 5;
                    continue;
                }
                if allow_csv_doubled && qmode == BackwardJsonQuote::CsvDoubled && inner.get(q..q + 2) == Some(b"\"\"") {
                    if bs.is_multiple_of(2) {
                        quote = None;
                    }
                    i = q + 2;
                    continue;
                }
                if inner.get(q) == Some(&b'"') {
                    if qmode == BackwardJsonQuote::Raw && bs.is_multiple_of(2) {
                        quote = None;
                        i = q + 1;
                        continue;
                    }
                    if qmode == BackwardJsonQuote::CsvDoubled && bs.is_multiple_of(2) {
                        return None;
                    }
                    if qmode == BackwardJsonQuote::SingleEscaped && bs % 4 == 1 {
                        quote = None;
                        i = q + 1;
                        continue;
                    }
                    if qmode == BackwardJsonQuote::TripleEscaped && bs % 4 == 3 {
                        quote = None;
                        i = q + 1;
                        continue;
                    }
                    i = q + 1;
                    continue;
                }
                i = q;
                continue;
            }
            if allow_csv_doubled && qmode == BackwardJsonQuote::CsvDoubled && inner[i] == b'"' {
                if inner.get(i + 1) == Some(&b'"') {
                    quote = None;
                    i += 2;
                    continue;
                }
                return None;
            }
            if inner[i] == b'"' && qmode == BackwardJsonQuote::Raw {
                quote = None;
            }
            i += 1;
            continue;
        }

        if allow_html_entities
            && inner[i] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&inner[i..])
        {
            quote = Some(BackwardJsonQuote::HtmlDoubleEntity);
            i += len;
            continue;
        }
        if inner[i] == b'\\' {
            let bs = count_consecutive_backslashes(inner, i);
            let q = i + bs;
            if bs % 4 == 2 && inner.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                quote = Some(BackwardJsonQuote::U0022DoubleBs);
                i = q + 5;
                continue;
            }
            if bs % 2 == 1 && inner.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                quote = Some(BackwardJsonQuote::U0022SingleBs);
                i = q + 5;
                continue;
            }
            if allow_csv_doubled && bs.is_multiple_of(2) && inner.get(q..q + 2) == Some(b"\"\"") {
                quote = Some(BackwardJsonQuote::CsvDoubled);
                i = q + 2;
                continue;
            }
            if inner.get(q) == Some(&b'"') {
                if bs.is_multiple_of(2) {
                    quote = Some(BackwardJsonQuote::Raw);
                    i = q + 1;
                    continue;
                }
                if bs % 4 == 1 {
                    quote = Some(BackwardJsonQuote::SingleEscaped);
                    i = q + 1;
                    continue;
                }
                if bs % 4 == 3 {
                    quote = Some(BackwardJsonQuote::TripleEscaped);
                    i = q + 1;
                    continue;
                }
            }
            i = q;
            continue;
        }
        if allow_csv_doubled && inner[i..].starts_with(b"\"\"") {
            quote = Some(BackwardJsonQuote::CsvDoubled);
            i += 2;
            continue;
        }
        match inner[i] {
            b'"' => {
                quote = Some(BackwardJsonQuote::Raw);
            }
            b'{' | b'[' => {
                depth += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
            }
            b',' if depth == 0 => {
                items.push(&inner[item_start..i]);
                item_start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }

    if quote.is_some() || depth != 0 {
        return None;
    }
    items.push(&inner[item_start..]);
    Some(items)
}

pub(crate) fn find_top_level_colon_with_csv(
    pair: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> Option<usize> {
    let mut depth = 0usize;
    let mut quote: Option<BackwardJsonQuote> = None;
    let mut i = 0usize;

    while i < pair.len() {
        if let Some(qmode) = quote {
            if allow_html_entities
                && pair[i] == b'&'
                && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&pair[i..])
            {
                if qmode == BackwardJsonQuote::HtmlDoubleEntity {
                    quote = None;
                }
                i += len;
                continue;
            }
            if pair[i] == b'\\' {
                let bs = count_consecutive_backslashes(pair, i);
                let q = i + bs;
                if bs % 4 == 2 && pair.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                    if qmode == BackwardJsonQuote::U0022DoubleBs {
                        quote = None;
                    }
                    i = q + 5;
                    continue;
                }
                if bs % 2 == 1 && pair.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                    if qmode == BackwardJsonQuote::U0022SingleBs {
                        quote = None;
                    }
                    i = q + 5;
                    continue;
                }
                if allow_csv_doubled && qmode == BackwardJsonQuote::CsvDoubled && pair.get(q..q + 2) == Some(b"\"\"") {
                    if bs.is_multiple_of(2) {
                        quote = None;
                    }
                    i = q + 2;
                    continue;
                }
                if pair.get(q) == Some(&b'"') {
                    if qmode == BackwardJsonQuote::Raw && bs.is_multiple_of(2) {
                        quote = None;
                        i = q + 1;
                        continue;
                    }
                    if qmode == BackwardJsonQuote::CsvDoubled && bs.is_multiple_of(2) {
                        return None;
                    }
                    if qmode == BackwardJsonQuote::SingleEscaped && bs % 4 == 1 {
                        quote = None;
                        i = q + 1;
                        continue;
                    }
                    if qmode == BackwardJsonQuote::TripleEscaped && bs % 4 == 3 {
                        quote = None;
                        i = q + 1;
                        continue;
                    }
                    i = q + 1;
                    continue;
                }
                i = q;
                continue;
            }
            if allow_csv_doubled && qmode == BackwardJsonQuote::CsvDoubled && pair[i] == b'"' {
                if pair.get(i + 1) == Some(&b'"') {
                    quote = None;
                    i += 2;
                    continue;
                }
                return None;
            }
            if pair[i] == b'"' && qmode == BackwardJsonQuote::Raw {
                quote = None;
            }
            i += 1;
            continue;
        }

        if allow_html_entities
            && pair[i] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&pair[i..])
        {
            quote = Some(BackwardJsonQuote::HtmlDoubleEntity);
            i += len;
            continue;
        }
        if pair[i] == b'\\' {
            let bs = count_consecutive_backslashes(pair, i);
            let q = i + bs;
            if bs % 4 == 2 && pair.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                quote = Some(BackwardJsonQuote::U0022DoubleBs);
                i = q + 5;
                continue;
            }
            if bs % 2 == 1 && pair.get(q..q + 5).is_some_and(|s| s.eq_ignore_ascii_case(b"u0022")) {
                quote = Some(BackwardJsonQuote::U0022SingleBs);
                i = q + 5;
                continue;
            }
            if allow_csv_doubled && bs.is_multiple_of(2) && pair.get(q..q + 2) == Some(b"\"\"") {
                quote = Some(BackwardJsonQuote::CsvDoubled);
                i = q + 2;
                continue;
            }
            if pair.get(q) == Some(&b'"') {
                if bs.is_multiple_of(2) {
                    quote = Some(BackwardJsonQuote::Raw);
                    i = q + 1;
                    continue;
                }
                if bs % 4 == 1 {
                    quote = Some(BackwardJsonQuote::SingleEscaped);
                    i = q + 1;
                    continue;
                }
                if bs % 4 == 3 {
                    quote = Some(BackwardJsonQuote::TripleEscaped);
                    i = q + 1;
                    continue;
                }
            }
            i = q;
            continue;
        }
        if allow_csv_doubled && pair[i..].starts_with(b"\"\"") {
            quote = Some(BackwardJsonQuote::CsvDoubled);
            i += 2;
            continue;
        }
        match pair[i] {
            b'"' => {
                quote = Some(BackwardJsonQuote::Raw);
            }
            b'{' | b'[' => {
                depth += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
            }
            b':' if depth == 0 => return Some(i),
            _ => {}
        }
        i += 1;
    }
    None
}

pub(crate) fn is_json_container_slice_with_csv(
    container: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> bool {
    let mut stack = vec![container];
    while let Some(cur_container) = stack.pop() {
        if cur_container.len() < 2 {
            return false;
        }
        let opener = cur_container[0];
        let closer = cur_container[cur_container.len() - 1];
        if !matches!((opener, closer), (b'{', b'}') | (b'[', b']')) {
            return false;
        }
        let inner = &cur_container[1..cur_container.len() - 1];
        let trimmed_inner = trim_json_ws(inner);
        if trimmed_inner.is_empty() {
            continue;
        }
        if trimmed_inner.len() >= 10
            && trimmed_inner[..10].eq_ignore_ascii_case(b"__guapjson")
            && trimmed_inner.ends_with(b"__")
        {
            continue;
        }
        if serde_json::from_slice::<Value>(cur_container).is_ok() {
            continue;
        }
        let Some(items) = split_top_level_json_items_with_csv(trimmed_inner, allow_html_entities, allow_csv_doubled)
        else {
            return false;
        };
        if items.is_empty() {
            return false;
        }
        if opener == b'[' {
            for item in items {
                let trimmed_item = trim_json_ws(item);
                if trimmed_item.is_empty() {
                    return false;
                }
                if is_json_primitive_or_string_token_with_csv(trimmed_item, allow_html_entities, allow_csv_doubled) {
                    continue;
                }
                if matches!(
                    (trimmed_item.first().copied(), trimmed_item.last().copied()),
                    (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))
                ) {
                    stack.push(trimmed_item);
                    continue;
                }
                return false;
            }
        } else {
            for pair in items {
                let Some(colon_pos) = find_top_level_colon_with_csv(pair, allow_html_entities, allow_csv_doubled)
                else {
                    return false;
                };
                let key = trim_json_ws(&pair[..colon_pos]);
                let val = trim_json_ws(&pair[colon_pos + 1..]);
                let valid_key = is_quoted_json_string_token_with_csv(key, allow_html_entities, allow_csv_doubled)
                    || (!key.is_empty()
                        && key
                            .iter()
                            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')));
                if !valid_key || val.is_empty() {
                    return false;
                }
                if is_json_primitive_or_string_token_with_csv(val, allow_html_entities, allow_csv_doubled) {
                    continue;
                }
                if matches!(
                    (val.first().copied(), val.last().copied()),
                    (Some(b'{'), Some(b'}')) | (Some(b'['), Some(b']'))
                ) {
                    stack.push(val);
                    continue;
                }
                return false;
            }
        }
    }
    true
}

#[cfg(test)]
pub(crate) fn is_json_container_slice(container: &[u8], allow_html_entities: bool, _depth: usize) -> bool {
    is_json_container_slice_with_csv(container, allow_html_entities, false)
}

pub(crate) fn ends_with_valid_json_container_with_csv(
    slice: &[u8],
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> bool {
    let Some(open_pos) = find_matching_json_container_start_with_csv(slice, allow_html_entities, allow_csv_doubled)
    else {
        return false;
    };
    is_json_container_slice_with_csv(&slice[open_pos..], allow_html_entities, allow_csv_doubled)
}

pub(crate) fn ends_with_valid_json_container(slice: &[u8], allow_html_entities: bool) -> bool {
    ends_with_valid_json_container_with_csv(slice, allow_html_entities, false)
}
