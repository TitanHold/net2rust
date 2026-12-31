//! Memoized backward/forward JSON container and comma-boundary scanners.

use super::*;

pub(crate) fn try_consume_quote_backward(
    bytes: &[u8],
    pos: usize,
    allow_html_entities: bool,
    allow_csv_doubled: bool,
) -> Option<(usize, BackwardJsonQuote)> {
    if allow_html_entities
        && let Some(q_start) = match_html_double_quote_entity_at_end(&bytes[..pos])
        && count_preceding_backslashes(bytes, 0, q_start).is_multiple_of(2)
    {
        return Some((q_start, BackwardJsonQuote::HtmlDoubleEntity));
    }
    if pos >= 6 && bytes[pos - 5..pos].eq_ignore_ascii_case(b"u0022") {
        let bs = count_preceding_backslashes(bytes, 0, pos - 5);
        if bs % 4 == 2 {
            return Some((pos - 7, BackwardJsonQuote::U0022DoubleBs));
        }
        if bs % 2 == 1 {
            return Some((pos - 6, BackwardJsonQuote::U0022SingleBs));
        }
    }
    if allow_csv_doubled && pos >= 2 && bytes[pos - 2..pos] == *b"\"\"" {
        let bs = count_preceding_backslashes(bytes, 0, pos - 2);
        if bs.is_multiple_of(2) {
            return Some((pos - 2, BackwardJsonQuote::CsvDoubled));
        }
    }
    if pos >= 1 && bytes[pos - 1] == b'"' {
        let bs = count_preceding_backslashes(bytes, 0, pos - 1);
        if bs.is_multiple_of(2) {
            return Some((pos - 1, BackwardJsonQuote::Raw));
        }
        if bs % 4 == 1 {
            return Some((pos - 2, BackwardJsonQuote::SingleEscaped));
        }
        if bs % 4 == 3 {
            return Some((pos - 4, BackwardJsonQuote::TripleEscaped));
        }
    }
    None
}

pub(crate) fn quote_prev_memo(
    bytes: &[u8],
    start_pos: usize,
    qmode: BackwardJsonQuote,
    memo: &mut JsonContainerMemo,
) -> Option<usize> {
    let qidx = qmode.index();
    let cached = memo.quote_prev[start_pos][qidx];
    if cached != 0 {
        return (cached != u32::MAX).then(|| (cached - 1) as usize);
    }
    let mut pos = start_pos;
    let res = loop {
        if pos == 0 {
            break None;
        }
        if memo.allow_html_entities
            && let Some(q_start) = match_html_double_quote_entity_at_end(&bytes[..pos])
            && count_preceding_backslashes(bytes, 0, q_start).is_multiple_of(2)
        {
            if qmode == BackwardJsonQuote::HtmlDoubleEntity {
                break Some(q_start);
            }
            pos = q_start;
            continue;
        }
        if pos >= 6 && bytes[pos - 5..pos].eq_ignore_ascii_case(b"u0022") {
            let bs = count_preceding_backslashes(bytes, 0, pos - 5);
            if bs % 4 == 2 {
                if qmode == BackwardJsonQuote::U0022DoubleBs {
                    break Some(pos - 7);
                }
                pos -= 7;
                continue;
            }
            if bs % 2 == 1 {
                if qmode == BackwardJsonQuote::U0022SingleBs {
                    break Some(pos - 6);
                }
                pos -= 6;
                continue;
            }
        }
        if memo.allow_csv_doubled
            && qmode == BackwardJsonQuote::CsvDoubled
            && pos >= 2
            && bytes[pos - 2..pos] == *b"\"\""
        {
            let bs = count_preceding_backslashes(bytes, 0, pos - 2);
            if bs.is_multiple_of(2) {
                break Some(pos - 2);
            }
            pos -= bs + 2;
            continue;
        }
        if bytes[pos - 1] == b'"' {
            let bs = count_preceding_backslashes(bytes, 0, pos - 1);
            match qmode {
                BackwardJsonQuote::Raw if bs.is_multiple_of(2) => break Some(pos - 1),
                BackwardJsonQuote::CsvDoubled if bs.is_multiple_of(2) => break None,
                BackwardJsonQuote::SingleEscaped if bs % 4 == 1 => break Some(pos - 2),
                BackwardJsonQuote::SingleEscaped if bs.is_multiple_of(2) => break None,
                BackwardJsonQuote::TripleEscaped if bs % 4 == 3 => break Some(pos - 4),
                BackwardJsonQuote::TripleEscaped if bs.is_multiple_of(2) || bs % 4 == 1 => break None,
                _ => {
                    pos -= bs + 1;
                    continue;
                }
            }
        }
        pos -= 1;
    };
    memo.quote_prev[start_pos][qidx] = match res {
        Some(p) => u32::try_from(p).unwrap_or(u32::MAX - 1).saturating_add(1),
        None => u32::MAX,
    };
    res
}

pub(crate) fn raw_bracket_match_memo(bytes: &[u8], end: usize, memo: &mut JsonContainerMemo) -> Option<usize> {
    if end == 0 || !matches!(bytes[end - 1], b'}' | b']') {
        return None;
    }
    let cached = memo.raw_bracket_match[end];
    if cached != 0 {
        return (cached != u32::MAX).then(|| (cached - 1) as usize);
    }
    let mut stack: Vec<(usize, usize)> = vec![(end, 0)];
    let mut depth = 1usize;
    let mut pos = end - 1;
    while pos > 0 {
        if let Some((q_content_end, qmode)) =
            try_consume_quote_backward(bytes, pos, memo.allow_html_entities, memo.allow_csv_doubled)
        {
            if let Some(q_open) = quote_prev_memo(bytes, q_content_end, qmode, memo) {
                pos = q_open;
                continue;
            }
            for (ce, _) in stack {
                memo.raw_bracket_match[ce] = u32::MAX;
            }
            return None;
        }
        match bytes[pos - 1] {
            b'}' | b']' => {
                let inner_cached = memo.raw_bracket_match[pos];
                if inner_cached == u32::MAX {
                    for (ce, _) in stack {
                        memo.raw_bracket_match[ce] = u32::MAX;
                    }
                    return None;
                }
                if inner_cached != 0 {
                    pos = (inner_cached - 1) as usize;
                } else {
                    stack.push((pos, depth));
                    depth += 1;
                    pos -= 1;
                }
            }
            b'{' | b'[' => {
                depth -= 1;
                let open_pos = pos - 1;
                if let Some(&(top_end, top_d)) = stack.last()
                    && depth == top_d
                {
                    stack.pop();
                    memo.raw_bracket_match[top_end] = u32::try_from(open_pos).unwrap_or(u32::MAX - 1).saturating_add(1);
                    if stack.is_empty() {
                        return Some(open_pos);
                    }
                }
                pos -= 1;
            }
            _ => {
                pos -= 1;
            }
        }
    }
    for (ce, _) in stack {
        memo.raw_bracket_match[ce] = u32::MAX;
    }
    None
}

pub(crate) fn find_matching_json_container_start_memo(
    bytes: &[u8],
    end: usize,
    memo: &mut JsonContainerMemo,
) -> Option<usize> {
    let close = *bytes.get(end.checked_sub(1)?)?;
    if !matches!(close, b'}' | b']') {
        return None;
    }
    let expected_open = if close == b'}' { b'{' } else { b'[' };
    let open_pos = raw_bracket_match_memo(bytes, end, memo)?;
    (bytes[open_pos] == expected_open).then_some(open_pos)
}

pub(crate) fn trim_json_ws_range(bytes: &[u8], start: usize, end: usize) -> (usize, usize) {
    let sub = &bytes[start..end];
    let s = skip_json_ws_forward(sub, 0);
    let e = skip_json_ws_backward(sub, sub.len());
    if s >= e { (start, start) } else { (start + s, start + e) }
}

pub(crate) fn split_top_level_json_items_backward_memo(
    bytes: &[u8],
    inner_start: usize,
    inner_end: usize,
    memo: &mut JsonContainerMemo,
) -> Option<Vec<(usize, usize)>> {
    let mut items = Vec::new();
    let mut item_end = inner_end;
    let mut p = inner_end;
    while p > inner_start {
        if let Some((q_content_end, qmode)) = try_consume_quote_backward(
            &bytes[inner_start..p],
            p - inner_start,
            memo.allow_html_entities,
            memo.allow_csv_doubled,
        ) {
            let abs_content_end = inner_start + q_content_end;
            let q_open = quote_prev_memo(bytes, abs_content_end, qmode, memo)?;
            if q_open < inner_start {
                return None;
            }
            p = q_open;
            continue;
        }
        match bytes[p - 1] {
            b'}' | b']' => {
                let open_pos = raw_bracket_match_memo(bytes, p, memo)?;
                if open_pos < inner_start {
                    return None;
                }
                p = open_pos;
            }
            b'{' | b'[' => return None,
            b',' => {
                items.push((p, item_end));
                item_end = p - 1;
                p -= 1;
            }
            _ => {
                p -= 1;
            }
        }
    }
    items.push((inner_start, item_end));
    Some(items)
}

pub(crate) fn find_top_level_colon_backward_memo(
    bytes: &[u8],
    pair_start: usize,
    pair_end: usize,
    memo: &mut JsonContainerMemo,
) -> Option<usize> {
    let mut p = pair_end;
    let mut found = None;
    while p > pair_start {
        if let Some((q_content_end, qmode)) = try_consume_quote_backward(
            &bytes[pair_start..p],
            p - pair_start,
            memo.allow_html_entities,
            memo.allow_csv_doubled,
        ) {
            let abs_content_end = pair_start + q_content_end;
            let q_open = quote_prev_memo(bytes, abs_content_end, qmode, memo)?;
            if q_open < pair_start {
                return None;
            }
            p = q_open;
            continue;
        }
        match bytes[p - 1] {
            b'}' | b']' => {
                let open_pos = raw_bracket_match_memo(bytes, p, memo)?;
                if open_pos < pair_start {
                    return None;
                }
                p = open_pos;
            }
            b'{' | b'[' => return None,
            b':' => {
                found = Some(p - 1);
                p -= 1;
            }
            _ => {
                p -= 1;
            }
        }
    }
    found
}

pub(crate) fn is_json_container_slice_memo(
    bytes: &[u8],
    start: usize,
    end: usize,
    memo: &mut JsonContainerMemo,
) -> bool {
    if memo.valid_container[end] != 0 {
        return memo.valid_container[end] == 2;
    }
    let mut stack = vec![(start, end, false)];
    let mark_stack_false = |stk: &[(usize, usize, bool)], m: &mut JsonContainerMemo| {
        for &(_, ce, _) in stk {
            m.valid_container[ce] = 1;
        }
    };
    while let Some((cur_start, cur_end, children_done)) = stack.pop() {
        if children_done {
            memo.valid_container[cur_end] = 2;
            continue;
        }
        if memo.valid_container[cur_end] != 0 {
            if memo.valid_container[cur_end] == 1 {
                mark_stack_false(&stack, memo);
                return false;
            }
            continue;
        }
        if cur_end < cur_start + 2 {
            memo.valid_container[cur_end] = 1;
            mark_stack_false(&stack, memo);
            return false;
        }
        let opener = bytes[cur_start];
        let closer = bytes[cur_end - 1];
        if !matches!((opener, closer), (b'{', b'}') | (b'[', b']')) {
            memo.valid_container[cur_end] = 1;
            mark_stack_false(&stack, memo);
            return false;
        }
        let (ts, te) = trim_json_ws_range(bytes, cur_start + 1, cur_end - 1);
        if ts >= te {
            memo.valid_container[cur_end] = 2;
            continue;
        }
        let trimmed_inner = &bytes[ts..te];
        if trimmed_inner.len() >= 10
            && trimmed_inner[..10].eq_ignore_ascii_case(b"__guapjson")
            && trimmed_inner.ends_with(b"__")
        {
            memo.valid_container[cur_end] = 2;
            continue;
        }
        let Some(items) = split_top_level_json_items_backward_memo(bytes, ts, te, memo) else {
            memo.valid_container[cur_end] = 1;
            mark_stack_false(&stack, memo);
            return false;
        };
        if items.is_empty() {
            memo.valid_container[cur_end] = 1;
            mark_stack_false(&stack, memo);
            return false;
        }
        let mut children = Vec::new();
        if opener == b'[' {
            for (is, ie) in items {
                let (its, ite) = trim_json_ws_range(bytes, is, ie);
                if its >= ite {
                    memo.valid_container[cur_end] = 1;
                    mark_stack_false(&stack, memo);
                    return false;
                }
                let trimmed_item = &bytes[its..ite];
                if is_json_primitive_or_string_token_with_csv(
                    trimmed_item,
                    memo.allow_html_entities,
                    memo.allow_csv_doubled,
                ) {
                    continue;
                }
                if ite >= its + 2
                    && matches!((bytes[its], bytes[ite - 1]), (b'{', b'}') | (b'[', b']'))
                    && find_matching_json_container_start_memo(bytes, ite, memo) == Some(its)
                {
                    if memo.valid_container[ite] == 1 {
                        memo.valid_container[cur_end] = 1;
                        mark_stack_false(&stack, memo);
                        return false;
                    }
                    if memo.valid_container[ite] == 0 {
                        children.push((its, ite));
                    }
                    continue;
                }
                memo.valid_container[cur_end] = 1;
                mark_stack_false(&stack, memo);
                return false;
            }
        } else {
            for (ps, pe) in items {
                let Some(colon_pos) = find_top_level_colon_backward_memo(bytes, ps, pe, memo) else {
                    memo.valid_container[cur_end] = 1;
                    mark_stack_false(&stack, memo);
                    return false;
                };
                let (ks, ke) = trim_json_ws_range(bytes, ps, colon_pos);
                let (vs, ve) = trim_json_ws_range(bytes, colon_pos + 1, pe);
                let key = if ks < ke { &bytes[ks..ke] } else { &[] };
                let valid_key =
                    is_quoted_json_string_token_with_csv(key, memo.allow_html_entities, memo.allow_csv_doubled)
                        || (!key.is_empty()
                            && key
                                .iter()
                                .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')));
                if !valid_key || vs >= ve {
                    memo.valid_container[cur_end] = 1;
                    mark_stack_false(&stack, memo);
                    return false;
                }
                let val = &bytes[vs..ve];
                if is_json_primitive_or_string_token_with_csv(val, memo.allow_html_entities, memo.allow_csv_doubled) {
                    continue;
                }
                if ve >= vs + 2
                    && matches!((bytes[vs], bytes[ve - 1]), (b'{', b'}') | (b'[', b']'))
                    && find_matching_json_container_start_memo(bytes, ve, memo) == Some(vs)
                {
                    if memo.valid_container[ve] == 1 {
                        memo.valid_container[cur_end] = 1;
                        mark_stack_false(&stack, memo);
                        return false;
                    }
                    if memo.valid_container[ve] == 0 {
                        children.push((vs, ve));
                    }
                    continue;
                }
                memo.valid_container[cur_end] = 1;
                mark_stack_false(&stack, memo);
                return false;
            }
        }
        if children.is_empty() {
            memo.valid_container[cur_end] = 2;
        } else {
            stack.push((cur_start, cur_end, true));
            for (cs, ce) in children {
                stack.push((cs, ce, false));
            }
        }
    }
    true
}

pub(crate) fn ends_with_valid_json_container_memo(bytes: &[u8], end: usize, memo: &mut JsonContainerMemo) -> bool {
    if memo.valid_container[end] != 0 {
        return memo.valid_container[end] == 2;
    }
    let Some(open_pos) = find_matching_json_container_start_memo(bytes, end, memo) else {
        memo.valid_container[end] = 1;
        return false;
    };
    is_json_container_slice_memo(bytes, open_pos, end, memo)
}

pub(crate) fn ends_with_json_value_before_comma_memo(
    bytes: &[u8],
    mut end: usize,
    mut memo: Option<&mut JsonMarkerMemo>,
) -> bool {
    let mut visited = Vec::new();
    let res = loop {
        if let Some(m) = memo.as_deref()
            && (m.flags[end] & 1) != 0
        {
            break false;
        }
        let slice = &bytes[..end];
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
                    .get_or_insert_with(|| JsonContainerMemo::new(bytes.len(), false, false));
                break ends_with_valid_json_container_memo(bytes, end, cm);
            }
            break ends_with_valid_json_container(slice, false);
        }
        let k = if slice.last().is_some_and(|&b| b.is_ascii_digit()) {
            let mut num_start = slice.len();
            while num_start > 0 && matches!(slice[num_start - 1], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                num_start -= 1;
            }
            if !is_json_number_token(&slice[num_start..]) {
                break false;
            }
            skip_json_ws_backward(slice, num_start)
        } else if let Some(prefix) = [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
            .into_iter()
            .find_map(|kw| slice.strip_suffix(kw))
        {
            skip_json_ws_backward(prefix, prefix.len())
        } else {
            break false;
        };

        if k == 0 {
            break true;
        }
        match slice[k - 1] {
            b'[' => break true,
            b':' => {
                let before_colon = skip_json_ws_backward(slice, k - 1);
                break ends_with_json_string_quote(&slice[..before_colon]);
            }
            b',' => {
                if memo.is_some() {
                    visited.push(end);
                }
                let before_comma = skip_json_ws_backward(slice, k - 1);
                if before_comma >= end {
                    break false;
                }
                end = before_comma;
            }
            _ => break false,
        }
    };
    if !res && let Some(m) = memo {
        m.flags[end] |= 1;
        for v in visited {
            m.flags[v] |= 1;
        }
    }
    res
}

pub(crate) fn starts_json_value_after_comma_memo(
    bytes: &[u8],
    mut pos: usize,
    json_marker_prefix: Option<&[u8]>,
    single_layer: bool,
    memo: Option<&mut JsonMarkerMemo>,
) -> bool {
    let mut visited = Vec::new();
    let res = loop {
        if pos >= bytes.len() {
            break false;
        }
        if let Some(m) = memo.as_deref()
            && (m.flags[pos] & 2) != 0
        {
            break false;
        }
        if bytes[pos] == b'\\' {
            let bs = count_consecutive_backslashes(bytes, pos);
            let q = pos + bs;
            if single_layer {
                if bs % 2 == 1 && bytes.get(q..q + 5) == Some(b"u0022") {
                    break true;
                }
            } else {
                if bs % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0022") {
                    break true;
                }
                if bs % 4 == 3 && bytes.get(q) == Some(&b'"') {
                    break true;
                }
            }
            if ((single_layer && bs % 2 == 1) || (!single_layer && bs % 4 == 1)) && bytes.get(q) == Some(&b'"') {
                let mut p = q + 1;
                let mut closed_at_after = None;
                let mut invalid = false;
                while p < bytes.len() {
                    if bytes[p] == b'\\' {
                        let inner_bs = count_consecutive_backslashes(bytes, p);
                        if bytes.get(p + inner_bs) == Some(&b'"') {
                            if single_layer {
                                if inner_bs % 2 == 1 {
                                    closed_at_after = Some(skip_json_ws_forward(bytes, p + inner_bs + 1));
                                    break;
                                }
                                p += inner_bs + 1;
                            } else {
                                if inner_bs % 4 == 1 {
                                    closed_at_after = Some(skip_json_ws_forward(bytes, p + inner_bs + 1));
                                    break;
                                }
                                if inner_bs.is_multiple_of(2) {
                                    invalid = true;
                                    break;
                                }
                                p += inner_bs + 1;
                            }
                        } else {
                            p += inner_bs;
                        }
                    } else if matches!(bytes[p], b'"' | b'\r' | b'\n' | b'\t') {
                        invalid = true;
                        break;
                    } else {
                        p += 1;
                    }
                }
                if invalid {
                    break false;
                }
                let Some(after) = closed_at_after else {
                    break false;
                };
                if after >= bytes.len() {
                    break true;
                }
                if matches!(bytes[after], b':' | b'}' | b']') {
                    break true;
                }
                if bytes[after] == b',' {
                    let next_pos = skip_json_ws_forward(bytes, after + 1);
                    if next_pos <= pos {
                        break false;
                    }
                    if memo.is_some() {
                        visited.push(pos);
                    }
                    pos = next_pos;
                    continue;
                }
                break false;
            }
            break false;
        }
        if single_layer && bytes[pos] == b'"' {
            let mut p = pos + 1;
            let mut closed_at_after = None;
            let mut invalid = false;
            while p < bytes.len() {
                if bytes[p] == b'\\' {
                    let inner_bs = count_consecutive_backslashes(bytes, p);
                    if bytes.get(p + inner_bs) == Some(&b'"') {
                        if inner_bs.is_multiple_of(2) {
                            closed_at_after = Some(skip_json_ws_forward(bytes, p + inner_bs + 1));
                            break;
                        }
                        p += inner_bs + 1;
                    } else {
                        p += inner_bs;
                    }
                } else if bytes[p] == b'"' {
                    closed_at_after = Some(skip_json_ws_forward(bytes, p + 1));
                    break;
                } else if matches!(bytes[p], b'\r' | b'\n' | b'\t') {
                    invalid = true;
                    break;
                } else {
                    p += 1;
                }
            }
            if invalid {
                break false;
            }
            let Some(after) = closed_at_after else {
                break false;
            };
            if after >= bytes.len() || matches!(bytes[after], b':' | b'}' | b']') {
                break true;
            }
            if bytes[after] == b',' {
                let next_pos = skip_json_ws_forward(bytes, after + 1);
                if next_pos <= pos {
                    break false;
                }
                if memo.is_some() {
                    visited.push(pos);
                }
                pos = next_pos;
                continue;
            }
            break false;
        }
        if matches!(bytes[pos], b'{' | b'[') {
            if let Some(mp) = json_marker_prefix
                && bytes[pos + 1..].starts_with(mp)
            {
                break true;
            }
            let inner = skip_json_ws_forward(bytes, pos + 1);
            if inner >= bytes.len() {
                break false;
            }
            if bytes[pos] == b'{' {
                break bytes[inner] == b'}'
                    || bytes[inner] == b'"'
                    || (bytes[inner] == b'\\' && {
                        let bs = count_consecutive_backslashes(bytes, inner);
                        let q = inner + bs;
                        ((bs % 2 == 1 || bs % 4 == 2) && bytes.get(q..q + 5) == Some(b"u0022"))
                            || (bs % 2 == 1 && bytes.get(q) == Some(&b'"'))
                    });
            }
            break bytes[inner] == b']'
                || matches!(bytes[inner], b'{' | b'[' | b'"' | b'-' | b'0'..=b'9')
                || (bytes[inner] == b'\\' && {
                    let bs = count_consecutive_backslashes(bytes, inner);
                    let q = inner + bs;
                    ((bs % 2 == 1 || bs % 4 == 2) && bytes.get(q..q + 5) == Some(b"u0022"))
                        || (bs % 2 == 1 && bytes.get(q) == Some(&b'"'))
                })
                || bytes[inner..].starts_with(b"true")
                || bytes[inner..].starts_with(b"false")
                || bytes[inner..].starts_with(b"null");
        }
        let val_end = if bytes[pos] == b'-' || bytes[pos].is_ascii_digit() {
            let mut e = pos;
            if bytes[e] == b'-' {
                e += 1;
            }
            let digits_start = e;
            while e < bytes.len() && matches!(bytes[e], b'0'..=b'9' | b'.' | b'e' | b'E' | b'+' | b'-') {
                e += 1;
            }
            (e > digits_start && is_json_number_token(&bytes[pos..e])).then_some(e)
        } else {
            [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()]
                .into_iter()
                .find_map(|kw| bytes[pos..].starts_with(kw).then_some(pos + kw.len()))
        };
        if let Some(ve) = val_end {
            let after = skip_json_ws_forward(bytes, ve);
            if after >= bytes.len() {
                break true;
            }
            if matches!(bytes[after], b'}' | b']') {
                break true;
            }
            if bytes[after] == b',' {
                let next_pos = skip_json_ws_forward(bytes, after + 1);
                if next_pos <= pos {
                    break false;
                }
                if memo.is_some() {
                    visited.push(pos);
                }
                pos = next_pos;
                continue;
            }
        }
        break false;
    };
    if !res && let Some(m) = memo {
        if pos < m.flags.len() {
            m.flags[pos] |= 2;
        }
        for v in visited {
            if v < m.flags.len() {
                m.flags[v] |= 2;
            }
        }
    }
    res
}

pub(crate) fn has_escaped_json_markers_with_options(
    bytes: &[u8],
    at_string_start: bool,
    json_marker_prefix: Option<&[u8]>,
    single_layer: bool,
    allow_shortcut_and_eof_adj: bool,
) -> bool {
    let mut memo: Option<JsonMarkerMemo> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            let bs = count_consecutive_backslashes(bytes, i);
            let q = i + bs;
            let matched_u0022_len = if single_layer {
                (bs % 2 == 1 && bytes.get(q..q + 5) == Some(b"u0022")).then_some(1usize)
            } else if bs % 4 == 2 {
                match bytes.get(q..q + 5) {
                    Some(b"u003c" | b"u003e" | b"u0027") if allow_shortcut_and_eof_adj => return true,
                    Some(b"u0022") => Some(2usize),
                    _ => None,
                }
            } else {
                None
            };
            if let Some(bs_prefix_len) = matched_u0022_len {
                let token_start = q - bs_prefix_len;
                let token_end = q + 5;
                let p = skip_json_ws_backward(bytes, token_start);
                let at_start_ws = at_string_start && p == 0;
                let preceded_by_json_delim = if p > 0 {
                    match bytes[p - 1] {
                        b'{' | b'[' => true,
                        b':' => {
                            let before_delim = skip_json_ws_backward(bytes, p - 1);
                            ends_with_json_string_quote(&bytes[..before_delim])
                        }
                        b',' => {
                            let before_delim = skip_json_ws_backward(bytes, p - 1);
                            let m = memo.get_or_insert_with(|| JsonMarkerMemo::new(bytes.len()));
                            ends_with_json_value_before_comma_memo(bytes, before_delim, Some(m))
                        }
                        _ => false,
                    }
                } else {
                    false
                };
                let n = skip_json_ws_forward(bytes, token_end);
                let followed_by_json_delim = n < bytes.len()
                    && (matches!(bytes[n], b':' | b'}' | b']')
                        || (bytes[n] == b',' && {
                            let after_comma = skip_json_ws_forward(bytes, n + 1);
                            let m = memo.get_or_insert_with(|| JsonMarkerMemo::new(bytes.len()));
                            starts_json_value_after_comma_memo(
                                bytes,
                                after_comma,
                                json_marker_prefix,
                                single_layer,
                                Some(m),
                            )
                        }));
                let adjacent_to_tag = allow_shortcut_and_eof_adj && token_end == bytes.len();
                if at_start_ws || preceded_by_json_delim || followed_by_json_delim || adjacent_to_tag {
                    return true;
                }
            }
            if allow_shortcut_and_eof_adj && !single_layer && bs % 4 == 3 && bytes.get(q) == Some(&b'"') {
                return true;
            }
            i = q;
        } else {
            i += 1;
        }
    }
    false
}

pub(crate) fn has_double_escaped_json_markers_with_marker(
    bytes: &[u8],
    at_string_start: bool,
    json_marker_prefix: Option<&[u8]>,
) -> bool {
    has_escaped_json_markers_with_options(bytes, at_string_start, json_marker_prefix, false, true)
}

pub(crate) fn precompute_u0022_json_ctx(
    lower_bytes: &[u8],
    at_string_start: bool,
    json_marker_prefix: Option<&[u8]>,
) -> (bool, bool) {
    if !lower_bytes.contains(&b'\\') {
        return (false, false);
    }
    let single = has_escaped_json_markers_with_options(lower_bytes, at_string_start, json_marker_prefix, true, false);
    let double = has_escaped_json_markers_with_options(lower_bytes, at_string_start, json_marker_prefix, false, false);
    (single, double)
}
