//! HTML-entity-encoded JSON/quote/keyMaterial detectors and HTML tag attribute verification.

use super::*;

pub(crate) fn find_html_quote_entity_close(
    lower_field: &[u8],
    start: usize,
    target_mode: HtmlQuoteMode,
) -> Option<(usize, usize)> {
    let mut j = start;
    while j < lower_field.len() {
        if lower_field[j] == b'\\' {
            let bs = count_consecutive_backslashes(lower_field, j);
            if lower_field.get(j + bs) == Some(&b'&')
                && let Some((qmode, len)) = match_html_quote_entity(&lower_field[j + bs..])
                && qmode == target_mode
            {
                if bs % 2 == 1 {
                    j += bs + len;
                    continue;
                }
                return Some((j + bs, j + bs + len));
            }
            j += bs;
            continue;
        }
        if lower_field[j] == b'&'
            && let Some((qmode, len)) = match_html_quote_entity(&lower_field[j..])
            && qmode == target_mode
        {
            return Some((j, j + len));
        }
        j += 1;
    }
    None
}

pub(crate) fn find_html_double_quote_entity_close(lower_field: &[u8], start: usize) -> Option<(usize, usize)> {
    find_html_quote_entity_close(lower_field, start, HtmlQuoteMode::DoubleEntity)
}

pub(crate) fn find_html_double_quote_entity_open_backward(slice: &[u8]) -> Option<usize> {
    let mut pos = slice.len();
    while pos > 0 {
        if slice[pos - 1] == b';'
            && let Some(q_start) = match_html_double_quote_entity_at_end(&slice[..pos])
            && count_preceding_backslashes(slice, 0, q_start).is_multiple_of(2)
        {
            return Some(q_start);
        }
        pos -= 1;
    }
    None
}

pub(crate) fn scan_json_primitive_end(slice: &[u8], pos: usize) -> Option<usize> {
    if pos >= slice.len() {
        return None;
    }
    if slice[pos] == b'-' || slice[pos].is_ascii_digit() {
        let mut e = pos;
        if slice[e] == b'-' {
            e += 1;
        }
        let digits_start = e;
        while e < slice.len() && matches!(slice[e], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
            e += 1;
        }
        if e > digits_start
            && is_json_number_token(&slice[pos..e])
            && !slice.get(e).is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
        {
            return Some(e);
        }
        return None;
    }
    for kw in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()] {
        if slice[pos..].starts_with(kw) {
            let end = pos + kw.len();
            if !slice.get(end).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_') {
                return Some(end);
            }
        }
    }
    None
}

pub(crate) fn find_csv_doubled_string_open_backward(slice: &[u8]) -> Option<usize> {
    if slice.len() < 4 || !slice.ends_with(b"\"\"") {
        return None;
    }
    let bs = count_preceding_backslashes(slice, 0, slice.len() - 2);
    if !bs.is_multiple_of(2) {
        return None;
    }
    let mut pos = slice.len() - 2;
    while pos > 0 {
        if pos >= 2 && slice[pos - 2..pos] == *b"\"\"" {
            let inner_bs = count_preceding_backslashes(slice, 0, pos - 2);
            if inner_bs.is_multiple_of(2) {
                return Some(pos - 2);
            }
            pos -= inner_bs + 2;
            continue;
        }
        if slice[pos - 1] == b'"' {
            return None;
        }
        pos -= 1;
    }
    None
}

pub(crate) fn span_has_unredacted_keymaterial_in_html_quote(lower_span: &[u8]) -> bool {
    if find_ascii_bytes(lower_span, 0, b"keymaterial").is_none() {
        return false;
    }
    let mut seg_start = 0usize;
    let mut search_from = 0usize;
    while let Some((rel_cs, rel_end)) = slice_contains_closing_keymaterial_tag(&lower_span[search_from..], true) {
        let cs = search_from + rel_cs;
        let close_end = search_from + rel_end;
        if !ends_with_gt_redacted(&lower_span[seg_start..cs]) {
            return true;
        }
        seg_start = close_end;
        search_from = close_end;
    }
    let mut pos = 0usize;
    while let Some(m) = find_opening_keymaterial_tag(lower_span, pos, true) {
        if m.syntax == TagSyntax::HtmlEscaped {
            return true;
        }
        let ctx = TagScanContext {
            in_csv_field: true,
            allow_double_bs: true,
            opened_with_u003c: m.opened_with_u003c,
            ..TagScanContext::default()
        };
        let Some((_cs, open_end, is_self_closing)) =
            find_tag_close_quote_aware(lower_span, m.after_name, m.syntax, ctx)
        else {
            return true;
        };
        if has_unredacted_inner_keymaterial_in_span(lower_span, m.after_name, open_end, true, ctx) {
            return true;
        }
        if is_self_closing {
            pos = open_end;
            continue;
        }
        let Some((close_start, close_end)) = find_closing_keymaterial_tag(lower_span, open_end, m.syntax, true) else {
            return true;
        };
        if lower_span[open_end..close_start].trim_ascii() != b"[redacted]" {
            return true;
        }
        pos = close_end;
    }
    false
}

pub(crate) fn html_json_value_or_list_reaches_close_or_km_memo(
    lower_field: &[u8],
    mut pos: usize,
    from_colon: bool,
    memo: &mut JsonMarkerMemo,
) -> bool {
    let mut after_colon = from_colon;
    let mut visited: Vec<(usize, bool)> = Vec::new();
    let res = loop {
        if pos >= lower_field.len() {
            break false;
        }
        let bit = if after_colon { 128u8 } else { 16u8 };
        if (memo.flags[pos] & bit) != 0 {
            break false;
        }
        visited.push((pos, after_colon));

        let val_end = if lower_field[pos] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&lower_field[pos..])
        {
            let content_start = pos + len;
            let Some((close_start, close_end)) = find_html_double_quote_entity_close(lower_field, content_start) else {
                break after_colon && span_has_unredacted_keymaterial_in_html_quote(&lower_field[content_start..]);
            };
            if after_colon && span_has_unredacted_keymaterial_in_html_quote(&lower_field[content_start..close_start]) {
                break true;
            }
            close_end
        } else if matches!(lower_field[pos], b'{' | b'[') {
            let end = scan_html_json_container_end_with_csv(lower_field, pos, true);
            if end <= pos || !is_json_container_slice_with_csv(&lower_field[pos..end], true, true) {
                break false;
            }
            end
        } else if let Some(ve) = scan_json_primitive_end(lower_field, pos) {
            ve
        } else {
            break false;
        };

        let mut after = val_end;
        while after < lower_field.len() && lower_field[after].is_ascii_whitespace() {
            after += 1;
        }
        if after >= lower_field.len() {
            break false;
        }
        if matches!(lower_field[after], b'}' | b']') {
            break true;
        }
        if after_colon && lower_field[after] == b':' {
            break false;
        }
        if !after_colon && lower_field[after] == b':' && lower_field[pos] == b'&' {
            after_colon = true;
            let mut val_start = after + 1;
            while val_start < lower_field.len() && lower_field[val_start].is_ascii_whitespace() {
                val_start += 1;
            }
            if val_start <= pos {
                break false;
            }
            pos = val_start;
            continue;
        }
        if lower_field[after] == b',' {
            after_colon = false;
            let mut next_pos = after + 1;
            while next_pos < lower_field.len() && lower_field[next_pos].is_ascii_whitespace() {
                next_pos += 1;
            }
            if next_pos <= pos {
                break false;
            }
            pos = next_pos;
            continue;
        }
        break false;
    };
    if !res {
        for (vp, vc) in visited {
            memo.flags[vp] |= if vc { 128u8 } else { 16u8 };
        }
    }
    res
}

pub(crate) fn is_valid_html_json_container_at(lower_field: &[u8], pos: usize) -> bool {
    if pos >= lower_field.len() || !matches!(lower_field[pos], b'{' | b'[') {
        return false;
    }
    let end = scan_html_json_container_end_with_csv(lower_field, pos, true);
    end > pos && is_json_container_slice_with_csv(&lower_field[pos..end], true, true)
}

pub(crate) fn html_quoted_entity_has_json_key_prefix(
    lower_field: &[u8],
    open_q_start: usize,
    memo: &mut JsonMarkerMemo,
) -> bool {
    let k = skip_json_ws_backward(lower_field, open_q_start);
    if k == 0 {
        return true;
    }
    match lower_field[k - 1] {
        b'{' => true,
        b',' => {
            let bc = skip_json_ws_backward(lower_field, k - 1);
            ends_with_html_json_value_before_comma_memo(lower_field, bc, false, Some(memo))
        }
        _ => false,
    }
}

pub(crate) fn is_html_colon_preceded_by_json_key(
    lower_field: &[u8],
    before_colon: usize,
    memo: &mut JsonMarkerMemo,
) -> bool {
    let prefix = &lower_field[..before_colon];
    if let Some(close_q_start) = match_html_double_quote_entity_at_end(prefix)
        && count_preceding_backslashes(prefix, 0, close_q_start).is_multiple_of(2)
        && let Some(open_q_start) = find_html_double_quote_entity_open_backward(&prefix[..close_q_start])
    {
        return html_quoted_entity_has_json_key_prefix(lower_field, open_q_start, memo);
    }
    if let Some(open_csv_q) = find_csv_doubled_string_open_backward(prefix) {
        return html_quoted_entity_has_json_key_prefix(lower_field, open_csv_q, memo);
    }
    let mut key_start = before_colon;
    while key_start > 0
        && (prefix[key_start - 1].is_ascii_alphanumeric() || matches!(prefix[key_start - 1], b'_' | b'-'))
    {
        key_start -= 1;
    }
    if key_start < before_colon {
        let k = skip_json_ws_backward(prefix, key_start);
        if k > 0 {
            return match prefix[k - 1] {
                b'{' => true,
                b',' => {
                    let bc = skip_json_ws_backward(prefix, k - 1);
                    ends_with_html_json_value_before_comma_memo(lower_field, bc, false, Some(memo))
                }
                _ => false,
            };
        }
    }
    false
}

pub(crate) fn html_quoted_entity_followed_by_json_structure_memo(
    lower_field: &[u8],
    open_q_start: usize,
    close_end: usize,
    memo: &mut JsonMarkerMemo,
) -> bool {
    let mut after = close_end;
    while after < lower_field.len() && lower_field[after].is_ascii_whitespace() {
        after += 1;
    }
    if after >= lower_field.len() {
        return false;
    }
    match lower_field[after] {
        b'}' | b']' => {
            let cm = memo
                .container
                .get_or_insert_with(|| JsonContainerMemo::new(lower_field.len(), true, true));
            ends_with_valid_json_container_memo(lower_field, after + 1, cm)
        }
        b':' => {
            let mut val_start = after + 1;
            while val_start < lower_field.len() && lower_field[val_start].is_ascii_whitespace() {
                val_start += 1;
            }
            if val_start >= lower_field.len() {
                return false;
            }
            if html_json_value_or_list_reaches_close_or_km_memo(lower_field, val_start, true, memo)
                || is_valid_html_json_container_at(lower_field, val_start)
            {
                return true;
            }
            lower_field[val_start] == b'&'
                && matches!(
                    match_html_quote_entity(&lower_field[val_start..]),
                    Some((HtmlQuoteMode::DoubleEntity, _))
                )
                && html_quoted_entity_has_json_key_prefix(lower_field, open_q_start, memo)
        }
        b',' => {
            let mut elem_start = after + 1;
            while elem_start < lower_field.len() && lower_field[elem_start].is_ascii_whitespace() {
                elem_start += 1;
            }
            html_json_value_or_list_reaches_close_or_km_memo(lower_field, elem_start, false, memo)
                || is_valid_html_json_container_at(lower_field, elem_start)
        }
        _ => false,
    }
}

pub(crate) fn html_colon_followed_by_json_value_memo(
    lower_field: &[u8],
    colon_pos: usize,
    allow_double_entity: bool,
    memo: &mut JsonMarkerMemo,
) -> bool {
    let mut val_start = colon_pos + 1;
    while val_start < lower_field.len() && lower_field[val_start].is_ascii_whitespace() {
        val_start += 1;
    }
    if val_start >= lower_field.len() {
        return false;
    }
    if allow_double_entity
        && lower_field[val_start] == b'&'
        && matches!(
            match_html_quote_entity(&lower_field[val_start..]),
            Some((HtmlQuoteMode::DoubleEntity, _))
        )
    {
        return true;
    }
    is_valid_html_json_container_at(lower_field, val_start)
        || html_json_value_or_list_reaches_close_or_km_memo(lower_field, val_start, true, memo)
}

pub(crate) fn has_unclosed_html_quot_km_leak(lower_field: &[u8], after_ws: usize, has_json_prefix: bool) -> bool {
    if has_json_prefix {
        return find_opening_keymaterial_tag(lower_field, after_ws, true).is_some();
    }
    span_has_unredacted_keymaterial_in_html_quote(&lower_field[after_ws..])
}

pub(crate) fn comma_html_double_quoted_value_is_json_or_km_memo(
    lower_field: &[u8],
    first_after_open_quote: usize,
    before_comma: usize,
    memo: &mut JsonMarkerMemo,
) -> bool {
    let has_json_prefix = ends_with_html_json_value_before_comma_memo(lower_field, before_comma, true, Some(memo));
    let fail_bit = if has_json_prefix { 64u8 } else { 32u8 };
    let mut pos = first_after_open_quote;
    let mut is_first = true;
    let mut visited_content_starts = Vec::new();
    let res = loop {
        let content_start = if is_first {
            is_first = false;
            pos
        } else if pos >= lower_field.len() {
            break false;
        } else if lower_field[pos] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&lower_field[pos..])
        {
            pos + len
        } else if matches!(lower_field[pos], b'{' | b'[') {
            let end = scan_html_json_container_end_with_csv(lower_field, pos, true);
            if end > pos && is_json_container_slice_with_csv(&lower_field[pos..end], true, true) {
                let mut after = end;
                while after < lower_field.len() && lower_field[after].is_ascii_whitespace() {
                    after += 1;
                }
                if after < lower_field.len() && matches!(lower_field[after], b'}' | b']') {
                    break true;
                }
                if after < lower_field.len() && lower_field[after] == b',' {
                    let mut next_pos = after + 1;
                    while next_pos < lower_field.len() && lower_field[next_pos].is_ascii_whitespace() {
                        next_pos += 1;
                    }
                    if next_pos <= pos {
                        break false;
                    }
                    pos = next_pos;
                    continue;
                }
                break has_json_prefix;
            }
            break false;
        } else {
            let Some(ve) = scan_json_primitive_end(lower_field, pos) else {
                break false;
            };
            let mut after = ve;
            while after < lower_field.len() && lower_field[after].is_ascii_whitespace() {
                after += 1;
            }
            if after < lower_field.len() && matches!(lower_field[after], b'}' | b']') {
                break true;
            }
            if after < lower_field.len() && lower_field[after] == b',' {
                let mut next_pos = after + 1;
                while next_pos < lower_field.len() && lower_field[next_pos].is_ascii_whitespace() {
                    next_pos += 1;
                }
                if next_pos <= pos {
                    break false;
                }
                pos = next_pos;
                continue;
            }
            break false;
        };

        if content_start <= lower_field.len() && (memo.flags[content_start] & fail_bit) != 0 {
            break false;
        }
        if content_start <= lower_field.len() {
            visited_content_starts.push(content_start);
        }

        if let Some((close_start, close_end)) = find_html_double_quote_entity_close(lower_field, content_start) {
            let mut after = close_end;
            while after < lower_field.len() && lower_field[after].is_ascii_whitespace() {
                after += 1;
            }
            let structural_json_after = after < lower_field.len()
                && (matches!(lower_field[after], b'}' | b']')
                    || (lower_field[after] == b':'
                        && html_colon_followed_by_json_value_memo(lower_field, after, has_json_prefix, memo)));
            if span_has_unredacted_keymaterial_in_html_quote(&lower_field[content_start..close_start])
                || (find_opening_keymaterial_tag(&lower_field[..close_start], content_start, true).is_some()
                    && (has_json_prefix || structural_json_after))
            {
                break true;
            }
            if structural_json_after {
                break true;
            }
            if after < lower_field.len() && lower_field[after] == b',' {
                let mut next_pos = after + 1;
                while next_pos < lower_field.len() && lower_field[next_pos].is_ascii_whitespace() {
                    next_pos += 1;
                }
                if next_pos <= pos {
                    break false;
                }
                pos = next_pos;
                continue;
            }
            break false;
        }
        let mut after_ws = content_start;
        while after_ws < lower_field.len() && lower_field[after_ws].is_ascii_whitespace() {
            after_ws += 1;
        }
        break has_unclosed_html_quot_km_leak(lower_field, after_ws, has_json_prefix);
    };
    if !res {
        for cs in visited_content_starts {
            memo.flags[cs] |= fail_bit;
        }
    }
    res
}

pub(crate) fn ends_with_html_json_value_before_comma_memo(
    full: &[u8],
    mut end: usize,
    mut allow_standalone: bool,
    mut memo: Option<&mut JsonMarkerMemo>,
) -> bool {
    let mut visited: Vec<(usize, bool)> = Vec::new();
    let res = loop {
        if let Some(m) = memo.as_deref() {
            let known_bit = if allow_standalone { 4u8 } else { 1u8 };
            let val_bit = if allow_standalone { 8u8 } else { 2u8 };
            if (m.flags[end] & known_bit) != 0 {
                break (m.flags[end] & val_bit) != 0;
            }
        }
        if memo.is_some() {
            visited.push((end, allow_standalone));
        }
        let slice = &full[..end];
        if let Some(close_q_start) = match_html_double_quote_entity_at_end(slice)
            && count_preceding_backslashes(slice, 0, close_q_start).is_multiple_of(2)
        {
            let Some(open_q_start) = find_html_double_quote_entity_open_backward(&slice[..close_q_start]) else {
                break false;
            };
            let k = skip_json_ws_backward(slice, open_q_start);
            if k == 0 {
                break allow_standalone;
            }
            match slice[k - 1] {
                b'[' | b'{' => break true,
                b',' => {
                    let bc = skip_json_ws_backward(slice, k - 1);
                    if bc >= end {
                        break false;
                    }
                    end = bc;
                    continue;
                }
                b':' => {
                    let bcol = skip_json_ws_backward(slice, k - 1);
                    if ends_with_json_string_quote(&slice[..bcol]) {
                        break true;
                    }
                    if bcol >= end {
                        break false;
                    }
                    end = bcol;
                    allow_standalone = true;
                    continue;
                }
                _ => break false,
            }
        }
        if ends_with_json_string_quote(slice) {
            break true;
        }
        if let Some(&close) = slice.last()
            && matches!(close, b'}' | b']')
        {
            let opener = if close == b'}' { b'{' } else { b'[' };
            if !slice.contains(&opener) {
                break false;
            }
            if let Some(m) = memo.as_deref_mut() {
                let cm = m
                    .container
                    .get_or_insert_with(|| JsonContainerMemo::new(full.len(), true, true));
                break ends_with_valid_json_container_memo(full, end, cm);
            }
            break ends_with_valid_json_container_with_csv(slice, true, true);
        }
        let (k, prefix_slice) = if slice.last().is_some_and(|&b| b.is_ascii_digit()) {
            let mut num_start = slice.len();
            while num_start > 0 && matches!(slice[num_start - 1], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                num_start -= 1;
            }
            if !is_json_number_token(&slice[num_start..]) {
                break false;
            }
            (skip_json_ws_backward(slice, num_start), slice)
        } else if let Some(prefix) = [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
            .into_iter()
            .find_map(|kw| slice.strip_suffix(kw))
        {
            (skip_json_ws_backward(prefix, prefix.len()), prefix)
        } else {
            break false;
        };

        if k == 0 {
            break allow_standalone;
        }
        match prefix_slice[k - 1] {
            b'[' => break true,
            b',' => {
                let bc = skip_json_ws_backward(prefix_slice, k - 1);
                if bc >= end {
                    break false;
                }
                end = bc;
            }
            b':' => {
                let bcol = skip_json_ws_backward(prefix_slice, k - 1);
                if ends_with_json_string_quote(&prefix_slice[..bcol]) {
                    break true;
                }
                if bcol >= end {
                    break false;
                }
                end = bcol;
                allow_standalone = true;
            }
            _ => break false,
        }
    };
    if let Some(m) = memo {
        for (ve, vas) in visited {
            let known_bit = if vas { 4u8 } else { 1u8 };
            let val_bit = if vas { 8u8 } else { 2u8 };
            m.flags[ve] |= known_bit;
            if res {
                m.flags[ve] |= val_bit;
            }
        }
    }
    res
}

pub(crate) fn field_has_html_encoded_json_or_keymaterial(lower_field: &[u8]) -> bool {
    let mut has_u003c_km = false;
    let mut pos = 0usize;
    while let Some(m) = find_opening_keymaterial_tag(lower_field, pos, true) {
        if m.syntax == TagSyntax::HtmlEscaped {
            return true;
        }
        if m.opened_with_u003c {
            has_u003c_km = true;
        }
        let open_close = find_tag_close_quote_aware(
            lower_field,
            m.after_name,
            m.syntax,
            TagScanContext {
                in_csv_field: true,
                allow_double_bs: true,
                opened_with_u003c: m.opened_with_u003c,
                ..TagScanContext::default()
            },
        );
        let open_tag_end = open_close.map_or(lower_field.len(), |(_, open_end, _)| open_end);
        let attr_span = &lower_field[m.after_name..open_tag_end];
        let mut k = 0usize;
        while k < attr_span.len() {
            if attr_span[k] == b'&' && match_html_quote_entity(&attr_span[k..]).is_some() {
                return true;
            }
            k += 1;
        }
        if open_close.is_none() {
            break;
        }
        pos = m.after_name;
    }
    if !lower_field.contains(&b'&') {
        return false;
    }
    let has_json_container = lower_field.contains(&b'{') || lower_field.contains(&b'[');
    let mut memo = JsonMarkerMemo::new(lower_field.len());
    let mut cached_next_double: Option<Option<(usize, usize)>> = None;
    let mut cached_next_single: Option<Option<(usize, usize)>> = None;
    let mut cached_next_km: Option<Option<usize>> = None;
    let mut last_false_double: Option<(usize, usize, usize)> = None;
    let mut last_false_single: Option<(usize, usize, usize)> = None;
    let mut i = 0usize;
    while i < lower_field.len() {
        if lower_field[i] == b'\\' {
            let bs = count_consecutive_backslashes(lower_field, i);
            if bs % 2 == 1
                && lower_field.get(i + bs) == Some(&b'&')
                && let Some((_qmode, len)) = match_html_quote_entity(&lower_field[i + bs..])
            {
                i += bs + len;
                continue;
            }
            i += bs;
            continue;
        }
        if lower_field[i] == b'&'
            && let Some((qmode, len)) = match_html_quote_entity(&lower_field[i..])
        {
            if qmode == HtmlQuoteMode::DoubleEntity {
                let open_q_start = i;
                let content_start = i + len;
                let close_opt = match cached_next_double {
                    Some(Some((cs, ce))) if cs >= content_start => Some((cs, ce)),
                    Some(None) => None,
                    _ => {
                        let found = find_html_double_quote_entity_close(lower_field, content_start);
                        cached_next_double = Some(found);
                        found
                    }
                };
                let span_end = close_opt.map_or(lower_field.len(), |(cs, _)| cs);
                let next_km = match cached_next_km {
                    Some(Some(km)) if km >= content_start => Some(km),
                    Some(None) => None,
                    _ => {
                        let found = find_ascii_bytes(lower_field, content_start, b"keymaterial");
                        cached_next_km = Some(found);
                        found
                    }
                };
                if let Some(km) = next_km
                    && km < span_end
                {
                    let already_verified_false = matches!(
                        last_false_double,
                        Some((prev_end, prev_cs, prev_km))
                            if prev_end == span_end
                                && prev_km == km
                                && find_ascii_bytes(&lower_field[prev_cs..content_start], 0, b"[redacted]").is_none()
                    );
                    if !already_verified_false
                        && span_has_unredacted_keymaterial_in_html_quote(&lower_field[content_start..span_end])
                    {
                        return true;
                    }
                    last_false_double = Some((span_end, content_start, km));
                }
                let mut p = i;
                while p > 0 && matches!(lower_field[p - 1], b' ' | b'\t' | b'\r' | b'\n') {
                    p -= 1;
                }
                if p > 0 {
                    match lower_field[p - 1] {
                        b'{' | b'[' => return true,
                        b':' => {
                            let mut before_colon = p - 1;
                            while before_colon > 0
                                && matches!(lower_field[before_colon - 1], b' ' | b'\t' | b'\r' | b'\n')
                            {
                                before_colon -= 1;
                            }
                            if is_html_colon_preceded_by_json_key(lower_field, before_colon, &mut memo) {
                                return true;
                            }
                        }
                        b',' => {
                            let mut before_comma = p - 1;
                            while before_comma > 0
                                && matches!(lower_field[before_comma - 1], b' ' | b'\t' | b'\r' | b'\n')
                            {
                                before_comma -= 1;
                            }
                            if ((has_json_container || has_u003c_km)
                                && ends_with_html_json_value_before_comma_memo(
                                    lower_field,
                                    before_comma,
                                    false,
                                    Some(&mut memo),
                                ))
                                || comma_html_double_quoted_value_is_json_or_km_memo(
                                    lower_field,
                                    content_start,
                                    before_comma,
                                    &mut memo,
                                )
                            {
                                return true;
                            }
                        }
                        _ => {}
                    }
                }
                if let Some((_close_start, close_end)) = close_opt
                    && html_quoted_entity_followed_by_json_structure_memo(
                        lower_field,
                        open_q_start,
                        close_end,
                        &mut memo,
                    )
                {
                    return true;
                }
            } else if qmode == HtmlQuoteMode::SingleEntity {
                let content_start = i + len;
                let close_opt = match cached_next_single {
                    Some(Some((cs, ce))) if cs >= content_start => Some((cs, ce)),
                    Some(None) => None,
                    _ => {
                        let found =
                            find_html_quote_entity_close(lower_field, content_start, HtmlQuoteMode::SingleEntity);
                        cached_next_single = Some(found);
                        found
                    }
                };
                let span_end = close_opt.map_or(lower_field.len(), |(cs, _)| cs);
                let next_km = match cached_next_km {
                    Some(Some(km)) if km >= content_start => Some(km),
                    Some(None) => None,
                    _ => {
                        let found = find_ascii_bytes(lower_field, content_start, b"keymaterial");
                        cached_next_km = Some(found);
                        found
                    }
                };
                if let Some(km) = next_km
                    && km < span_end
                {
                    let already_verified_false = matches!(
                        last_false_single,
                        Some((prev_end, prev_cs, prev_km))
                            if prev_end == span_end
                                && prev_km == km
                                && find_ascii_bytes(&lower_field[prev_cs..content_start], 0, b"[redacted]").is_none()
                    );
                    if !already_verified_false
                        && span_has_unredacted_keymaterial_in_html_quote(&lower_field[content_start..span_end])
                    {
                        return true;
                    }
                    last_false_single = Some((span_end, content_start, km));
                }
            }
            i += len;
            continue;
        }
        i += 1;
    }
    false
}

pub(crate) fn is_inline_prefixed_rfc4180_csv(bytes: &[u8], lower_rest: &[u8]) -> bool {
    if !bytes.contains(&b'\n') && !bytes.contains(&b'\r') {
        return false;
    }
    if parse_rfc4180_csv_fields(bytes).is_err() {
        return false;
    }
    let csv_ranges = collect_rfc4180_csv_quoted_content_ranges(lower_rest, false, false);
    if !csv_ranges.iter().any(|&(_, _, closed)| closed) {
        return false;
    }
    let mut outside = Vec::new();
    let mut prev = 0usize;
    for &(cs, ce, closed) in &csv_ranges {
        if closed && cs >= prev && ce <= lower_rest.len() {
            outside.extend_from_slice(&lower_rest[prev..cs]);
            prev = ce;
        }
    }
    if prev < lower_rest.len() {
        outside.extend_from_slice(&lower_rest[prev..]);
    }
    if contains_html_entity_bytes(&outside) {
        return false;
    }
    if contains_html_entity_bytes(lower_rest) {
        let all_entity_fields_csv_doubled = csv_ranges.iter().all(|&(cs, ce, closed)| {
            if !closed || !contains_html_entity_bytes(&lower_rest[cs..ce]) {
                return true;
            }
            let field = &lower_rest[cs..ce];
            !field_has_html_encoded_json_or_keymaterial(field) && field.windows(2).any(|w| w == b"\"\"")
        });
        return outside.contains(&b',') && all_entity_fields_csv_doubled;
    }
    true
}

pub(crate) fn is_html_document_or_fragment(bytes: &[u8]) -> bool {
    let mut rest = bytes.trim_ascii_start();
    while let Some(after_open) = rest.strip_prefix(b"<!--") {
        let Some(end_rel) = find_ascii_bytes(after_open, 0, b"-->") else {
            return false;
        };
        rest = after_open[end_rel + 3..].trim_ascii_start();
    }
    if !rest.starts_with(b"<") {
        return false;
    }
    let lower_prefix: Vec<u8> = rest.iter().take(128).map(u8::to_ascii_lowercase).collect();
    if is_raw_keymaterial_open_at(&lower_prefix, 0) {
        return false;
    }
    if lower_prefix.starts_with(b"<!doctype")
        && matches!(lower_prefix.get(9).copied(), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return true;
    }
    const BLOCK_HTML_TAGS: &[&[u8]] = &[
        b"html",
        b"head",
        b"meta",
        b"title",
        b"style",
        b"script",
        b"body",
        b"h1",
        b"h2",
        b"h3",
        b"h4",
        b"h5",
        b"h6",
        b"div",
        b"p",
        b"pre",
        b"textarea",
        b"table",
        b"thead",
        b"tbody",
        b"tfoot",
        b"tr",
        b"th",
        b"td",
        b"ul",
        b"ol",
        b"li",
        b"br",
        b"hr",
        b"section",
        b"article",
        b"header",
        b"footer",
        b"nav",
        b"main",
        b"aside",
        b"figure",
        b"figcaption",
        b"caption",
        b"colgroup",
        b"col",
    ];
    for &tag in BLOCK_HTML_TAGS {
        let after = 1 + tag.len();
        if lower_prefix.get(1..after) == Some(tag)
            && matches!(
                lower_prefix.get(after).copied(),
                Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
            )
        {
            return true;
        }
    }
    const INLINE_HTML_TAGS: &[&[u8]] = &[b"b", b"i", b"em", b"strong", b"a", b"span", b"code"];
    for &tag in INLINE_HTML_TAGS {
        let after = 1 + tag.len();
        if lower_prefix.get(1..after) == Some(tag)
            && matches!(
                lower_prefix.get(after).copied(),
                Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')
            )
        {
            let lower_rest = to_ascii_lowercase_vec(rest);
            let scan_start = find_html_open_tag_end(&lower_rest, 0).unwrap_or(after);
            if contains_block_html_tag(&lower_rest, scan_start, BLOCK_HTML_TAGS) {
                return true;
            }
            let has_close_tag = find_html_close_tag(&lower_rest, after, tag).is_some();
            if !(has_close_tag && contains_html_entity_bytes(&lower_rest[after..]))
                && is_inline_prefixed_rfc4180_csv(bytes, &lower_rest)
            {
                return false;
            }
            if has_close_tag {
                return true;
            }
            return contains_html_entity_bytes(&lower_rest[after..]);
        }
    }
    false
}

#[cfg(test)]
pub(crate) fn check_html_tag_attributes(attr_slice: &[u8]) -> Result<(), ReportError> {
    check_html_tag_attributes_with_depth(attr_slice, 0)
}

pub(crate) fn check_html_tag_attributes_with_depth(attr_slice: &[u8], depth: usize) -> Result<(), ReportError> {
    let has_km = contains_ascii_case_insensitive(attr_slice, b"keymaterial");
    let mut lower_attr_opt: Option<Vec<u8>> = None;
    let mut unredacted_close_cache: [Option<Option<usize>>; 2] = [None, None];
    let mut no_closing_tag = [false; 2];
    let mut k = 0usize;
    while k < attr_slice.len() {
        let loop_start = k;
        while k < attr_slice.len() && (attr_slice[k].is_ascii_whitespace() || matches!(attr_slice[k], b'/' | b'>')) {
            k += 1;
        }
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
        if name_slice.contains(&b'<') {
            assert_r4_clean_raw_bytes(name_slice)?;
        }
        if name_slice.contains(&b'&') || contains_ascii_case_insensitive(name_slice, b"\\u003c") {
            let decoded = unescape_html_entities_cow(name_slice);
            assert_r4_clean_html_attr_decoded_with_depth(&decoded, depth)?;
        }
        while k < attr_slice.len() && attr_slice[k].is_ascii_whitespace() {
            k += 1;
        }
        if attr_slice.get(k) != Some(&b'=') {
            if k <= loop_start {
                k = loop_start + 1;
            }
            continue;
        }
        k += 1;
        while k < attr_slice.len() && attr_slice[k].is_ascii_whitespace() {
            k += 1;
        }
        if k >= attr_slice.len() {
            break;
        }
        let val_slice = if matches!(attr_slice[k], b'"' | b'\'') {
            let q = attr_slice[k];
            let val_start = k + 1;
            let mut val_end = val_start;
            while val_end < attr_slice.len() && attr_slice[val_end] != q {
                val_end += 1;
            }
            k = if val_end < attr_slice.len() {
                val_end + 1
            } else {
                val_end
            };
            &attr_slice[val_start..val_end]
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
            &attr_slice[val_start..k]
        };
        if !val_slice.is_empty() {
            let decoded = unescape_html_entities_cow(val_slice);
            assert_r4_clean_html_attr_decoded_with_depth(&decoded, depth)?;
        }
        if k <= loop_start {
            k = loop_start + 1;
        }
    }
    Ok(())
}

pub(crate) fn match_html_amp_entity(rest: &[u8]) -> Option<usize> {
    if rest.get(..5).is_some_and(|s| s.eq_ignore_ascii_case(b"&amp;")) {
        return Some(5);
    }
    if let Some((cp, len)) = parse_html_numeric_char_ref(rest)
        && cp == u32::from(b'&')
    {
        return Some(len);
    }
    None
}

pub(crate) fn contains_json_opener_or_html_entity(bytes: &[u8]) -> bool {
    if bytes.contains(&b'{') || bytes.contains(&b'[') {
        return true;
    }
    if !bytes.contains(&b'&') {
        return false;
    }
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && let Some((cp, len)) = parse_html_numeric_char_ref(&bytes[i..])
        {
            if matches!(cp, 123 | 91) {
                return true;
            }
            i += len;
            continue;
        }
        i += 1;
    }
    false
}

pub(crate) fn ends_with_html_json_opener_entity(bytes: &[u8], end: usize) -> bool {
    if end > 3 && bytes[end - 1] == b';' {
        let search_start = end.saturating_sub(12);
        if let Some(rel_amp) = bytes[search_start..end].iter().rposition(|&b| b == b'&') {
            let start = search_start + rel_amp;
            if let Some((cp, len)) = parse_html_numeric_char_ref(&bytes[start..end])
                && start + len == end
                && matches!(cp, 123 | 91)
            {
                return true;
            }
        }
    }
    false
}

pub(crate) fn starts_with_html_json_closer_entity(rest: &[u8]) -> bool {
    matches!(parse_html_numeric_char_ref(rest), Some((125 | 93, _)))
}

pub(crate) fn has_double_encoded_html_syntax(raw: &[u8]) -> bool {
    let mut i = 0usize;
    while i < raw.len() {
        if raw[i] == b'&'
            && let Some(amp_len) = match_html_amp_entity(&raw[i..])
        {
            let after = &raw[i + amp_len..];
            if after.get(..5).is_some_and(|s| s.eq_ignore_ascii_case(b"quot;"))
                || after.get(..5).is_some_and(|s| s.eq_ignore_ascii_case(b"apos;"))
                || after.get(..3).is_some_and(|s| s.eq_ignore_ascii_case(b"lt;"))
                || after.get(..3).is_some_and(|s| s.eq_ignore_ascii_case(b"gt;"))
            {
                return true;
            }
            if after.starts_with(b"#") {
                let mut probe = Vec::with_capacity(after.len().min(12) + 1);
                probe.push(b'&');
                probe.extend_from_slice(&after[..after.len().min(12)]);
                if let Some((cp, _)) = parse_html_numeric_char_ref(&probe)
                    && matches!(cp, 34 | 39 | 47 | 60 | 62)
                {
                    return true;
                }
            }
            i += amp_len;
            continue;
        }
        i += 1;
    }
    false
}

pub(crate) fn has_html_entity_json_delim(lower_bytes: &[u8]) -> bool {
    if !lower_bytes.contains(&b'&') || !contains_json_opener_or_html_entity(lower_bytes) {
        return false;
    }
    let mut i = 0usize;
    while i < lower_bytes.len() {
        if lower_bytes[i] == b'&'
            && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&lower_bytes[i..])
        {
            let before = skip_json_ws_backward(lower_bytes, i);
            if before > 0
                && (matches!(lower_bytes[before - 1], b'{' | b'[' | b':' | b',')
                    || ends_with_html_json_opener_entity(lower_bytes, before))
            {
                return true;
            }
            let after = skip_json_ws_forward(lower_bytes, i + len);
            if after < lower_bytes.len()
                && (matches!(lower_bytes[after], b':' | b',' | b'}' | b']')
                    || starts_with_html_json_closer_entity(&lower_bytes[after..]))
            {
                return true;
            }
            i += len;
            continue;
        }
        i += 1;
    }
    false
}

pub(crate) fn is_raw_keymaterial_close_at(lower_bytes: &[u8], pos: usize) -> bool {
    if lower_bytes.get(pos..pos + 2) != Some(b"</") {
        return false;
    }
    let mut p = pos + 2;
    while p < lower_bytes.len() && is_xml_ncname_char(lower_bytes[p]) {
        p += 1;
    }
    let name = if lower_bytes.get(p) == Some(&b':') {
        p += 1;
        let name_start = p;
        while p < lower_bytes.len() && is_xml_ncname_char(lower_bytes[p]) {
            p += 1;
        }
        &lower_bytes[name_start..p]
    } else {
        &lower_bytes[pos + 2..p]
    };
    name == b"keymaterial" && matches!(lower_bytes.get(p).copied(), Some(b'>' | b' ' | b'\t' | b'\r' | b'\n'))
}
