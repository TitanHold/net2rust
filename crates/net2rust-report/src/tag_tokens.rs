//! XML/HTML tag syntax types, entity matchers, JSON unicode escapes, and Markdown row predicates.

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TagSyntax {
    Raw,
    HtmlEscaped,
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct OpeningTagMatch {
    pub(crate) open_start: usize,
    pub(crate) after_name: usize,
    pub(crate) syntax: TagSyntax,
    pub(crate) opened_with_u003c: bool,
}

#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TagScanContext {
    pub(crate) in_csv_field: bool,
    pub(crate) in_json_string: bool,
    pub(crate) in_markdown_json_string: bool,
    pub(crate) in_markdown_table_line: bool,
    pub(crate) in_double_escaped_json: bool,
    pub(crate) in_nested_json_string: bool,
    pub(crate) allow_double_bs: bool,
    pub(crate) opened_with_u003c: bool,
    pub(crate) allow_tsv_tabs: bool,
    pub(crate) in_decoded_u0022_json_ctx: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RawQuoteMode {
    None,
    Single,
    DoubleRaw,
    DoubleCsv,
    DoubleJson,
    DoubleCsvJson,
    DoubleMarkdownJson,
    U0022Single,
    U0022DoubleBs,
    U0027Single,
    U0027DoubleBs,
    HtmlDoubleEntity,
    HtmlSingleEntity,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HtmlQuoteMode {
    None,
    DoubleEntity,
    SingleEntity,
    RawSingle,
    RawDouble,
    U0022DoubleBs,
    U0027Single,
    U0027DoubleBs,
}

pub(crate) fn is_xml_ncname_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-')
}

#[inline]
pub(crate) fn find_ascii_bytes(haystack: &[u8], start: usize, needle: &[u8]) -> Option<usize> {
    let nlen = needle.len();
    if start > haystack.len() || haystack.len() - start < nlen {
        return None;
    }
    if nlen == 0 {
        return Some(start);
    }
    let first = needle[0];
    let limit = haystack.len() - nlen;
    let mut i = start;
    while i <= limit {
        if haystack[i] == first && &haystack[i..i + nlen] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}

pub(crate) fn is_preceded_by_eq(bytes: &[u8], start: usize, pos: usize) -> bool {
    let mut j = pos;
    while j > start && bytes[j - 1].is_ascii_whitespace() {
        j -= 1;
    }
    j > start && bytes[j - 1] == b'='
}

pub(crate) fn count_consecutive_backslashes(bytes: &[u8], start: usize) -> usize {
    let mut n = 0usize;
    while start + n < bytes.len() && bytes[start + n] == b'\\' {
        n += 1;
    }
    n
}

pub(crate) fn count_preceding_backslashes(bytes: &[u8], min_start: usize, pos: usize) -> usize {
    let mut n = 0usize;
    while pos > min_start + n && bytes[pos - 1 - n] == b'\\' {
        n += 1;
    }
    n
}

pub(crate) fn parse_html_numeric_char_ref(rest: &[u8]) -> Option<(u32, usize)> {
    if !rest.starts_with(b"&#") {
        return None;
    }
    let semi_rel = rest[2..rest.len().min(12)].iter().position(|&b| b == b';')?;
    let body = &rest[2..2 + semi_rel];
    if body.is_empty() {
        return None;
    }
    let cp = if let Some(hex) = body.strip_prefix(b"x").or_else(|| body.strip_prefix(b"X")) {
        if hex.is_empty() || hex.len() > 6 || !hex.iter().all(u8::is_ascii_hexdigit) {
            return None;
        }
        let s = std::str::from_utf8(hex).ok()?;
        u32::from_str_radix(s, 16).ok()?
    } else {
        if body.len() > 7 || !body.iter().all(u8::is_ascii_digit) {
            return None;
        }
        let s = std::str::from_utf8(body).ok()?;
        s.parse::<u32>().ok()?
    };
    if cp == 0 || char::from_u32(cp).is_none() {
        return None;
    }
    Some((cp, 2 + semi_rel + 1))
}

pub(crate) fn match_html_quote_entity(rest: &[u8]) -> Option<(HtmlQuoteMode, usize)> {
    if rest.get(..6).is_some_and(|s| s.eq_ignore_ascii_case(b"&quot;")) {
        return Some((HtmlQuoteMode::DoubleEntity, 6));
    }
    if rest.get(..6).is_some_and(|s| s.eq_ignore_ascii_case(b"&apos;")) {
        return Some((HtmlQuoteMode::SingleEntity, 6));
    }
    if let Some((cp, len)) = parse_html_numeric_char_ref(rest) {
        if cp == u32::from(b'"') {
            return Some((HtmlQuoteMode::DoubleEntity, len));
        }
        if cp == u32::from(b'\'') {
            return Some((HtmlQuoteMode::SingleEntity, len));
        }
    }
    None
}

pub(crate) fn match_html_lt_entity(rest: &[u8]) -> Option<usize> {
    if rest.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"&lt;")) {
        return Some(4);
    }
    if let Some((cp, len)) = parse_html_numeric_char_ref(rest)
        && cp == u32::from(b'<')
    {
        return Some(len);
    }
    None
}

pub(crate) fn match_html_gt_entity(rest: &[u8]) -> Option<usize> {
    if rest.get(..4).is_some_and(|s| s.eq_ignore_ascii_case(b"&gt;")) {
        return Some(4);
    }
    if let Some((cp, len)) = parse_html_numeric_char_ref(rest)
        && cp == u32::from(b'>')
    {
        return Some(len);
    }
    None
}

pub(crate) fn match_html_slash_entity(rest: &[u8]) -> Option<usize> {
    if rest.starts_with(b"/") {
        return Some(1);
    }
    if let Some((cp, len)) = parse_html_numeric_char_ref(rest)
        && cp == u32::from(b'/')
    {
        return Some(len);
    }
    None
}

pub(crate) fn match_html_br_entity(rest: &[u8]) -> Option<usize> {
    let lt_len = match_html_lt_entity(rest)?;
    let after_lt = rest.get(lt_len..)?;
    if after_lt.len() < 2 || !after_lt[..2].eq_ignore_ascii_case(b"br") {
        return None;
    }
    let gt_len = match_html_gt_entity(&after_lt[2..])?;
    Some(lt_len + 2 + gt_len)
}

pub(crate) fn ends_with_html_lt_entity(bytes: &[u8], min_start: usize, end: usize) -> Option<usize> {
    if end >= min_start + 4 && bytes[end - 4..end].eq_ignore_ascii_case(b"&lt;") {
        return Some(end - 4);
    }
    if end > min_start + 3 && bytes[end - 1] == b';' {
        let search_start = end.saturating_sub(12).max(min_start);
        if let Some(rel_amp) = bytes[search_start..end].iter().rposition(|&b| b == b'&') {
            let start = search_start + rel_amp;
            if let Some(len) = match_html_lt_entity(&bytes[start..end])
                && start + len == end
            {
                return Some(start);
            }
        }
    }
    None
}

pub(crate) fn ends_with_html_slash_entity(bytes: &[u8], min_start: usize, end: usize) -> Option<usize> {
    if end > min_start && bytes[end - 1] == b'/' {
        return Some(end - 1);
    }
    if end > min_start + 3 && bytes[end - 1] == b';' {
        let search_start = end.saturating_sub(12).max(min_start);
        if let Some(rel_amp) = bytes[search_start..end].iter().rposition(|&b| b == b'&') {
            let start = search_start + rel_amp;
            if let Some(len) = match_html_slash_entity(&bytes[start..end])
                && start + len == end
            {
                return Some(start);
            }
        }
    }
    None
}

pub(crate) fn ends_with_html_close_prefix_with_json(
    bytes: &[u8],
    min_start: usize,
    end: usize,
    allow_double_bs: bool,
) -> Option<usize> {
    let slash_start = if end >= min_start + 5 && &bytes[end - 5..end] == b"u002f" {
        let bs = count_preceding_backslashes(bytes, min_start, end - 5);
        if bs % 2 == 1 {
            end - 6
        } else if allow_double_bs && bs % 4 == 2 {
            end - 7
        } else {
            return None;
        }
    } else if end > min_start && bytes[end - 1] == b'/' {
        let bs = count_preceding_backslashes(bytes, min_start, end - 1);
        if bs == 0 {
            end - 1
        } else if bs % 2 == 1 {
            end - 2
        } else if allow_double_bs && bs % 4 == 2 {
            end - 3
        } else {
            return None;
        }
    } else {
        ends_with_html_slash_entity(bytes, min_start, end)?
    };
    ends_with_html_lt_entity(bytes, min_start, slash_start)
}

pub(crate) fn starts_with_escaped_ws(bytes: &[u8], allow_double_bs: bool) -> Option<usize> {
    if bytes.starts_with(b"\\n") || bytes.starts_with(b"\\r") || bytes.starts_with(b"\\t") {
        Some(2)
    } else if allow_double_bs
        && (bytes.starts_with(b"\\\\n") || bytes.starts_with(b"\\\\r") || bytes.starts_with(b"\\\\t"))
    {
        Some(3)
    } else {
        None
    }
}

pub(crate) fn match_json_u00_char(bytes: &[u8], allow_double_bs: bool) -> Option<(u8, usize)> {
    let (hex, len) = if allow_double_bs && bytes.starts_with(b"\\\\u00") && bytes.len() >= 7 {
        (&bytes[5..7], 7)
    } else if bytes.starts_with(b"\\u00") && bytes.len() >= 6 {
        (&bytes[4..6], 6)
    } else {
        return None;
    };
    let ch = match hex {
        b"3c" => b'<',
        b"3e" => b'>',
        b"2f" => b'/',
        b"22" => b'"',
        b"27" => b'\'',
        b"20" => b' ',
        b"09" => b'\t',
        b"0a" => b'\n',
        b"0d" => b'\r',
        _ => return None,
    };
    Some((ch, len))
}

pub(crate) fn ends_with_lt_token(bytes: &[u8], min_start: usize, end: usize, allow_double_bs: bool) -> Option<usize> {
    if end >= min_start + 5 && &bytes[end - 5..end] == b"u003c" {
        let bs = count_preceding_backslashes(bytes, min_start, end - 5);
        if bs % 2 == 1 {
            Some(end - 6)
        } else if allow_double_bs && bs % 4 == 2 {
            Some(end - 7)
        } else {
            None
        }
    } else if end > min_start && bytes[end - 1] == b'<' {
        Some(end - 1)
    } else {
        None
    }
}

pub(crate) fn ends_with_close_tag_prefix(
    bytes: &[u8],
    min_start: usize,
    end: usize,
    allow_double_bs: bool,
) -> Option<usize> {
    let slash_start = if end >= min_start + 5 && &bytes[end - 5..end] == b"u002f" {
        let bs = count_preceding_backslashes(bytes, min_start, end - 5);
        if bs % 2 == 1 {
            end - 6
        } else if allow_double_bs && bs % 4 == 2 {
            end - 7
        } else {
            return None;
        }
    } else if end > min_start && bytes[end - 1] == b'/' {
        let bs = count_preceding_backslashes(bytes, min_start, end - 1);
        if bs == 0 {
            end - 1
        } else if bs % 2 == 1 {
            end - 2
        } else if allow_double_bs && bs % 4 == 2 {
            end - 3
        } else {
            return None;
        }
    } else {
        return None;
    };
    ends_with_lt_token(bytes, min_start, slash_start, allow_double_bs)
}

pub(crate) fn preceded_by_slash_token(bytes: &[u8], min_start: usize, pos: usize, allow_double_bs: bool) -> bool {
    if pos >= min_start + 5 && &bytes[pos - 5..pos] == b"u002f" {
        let bs = count_preceding_backslashes(bytes, min_start, pos - 5);
        bs % 2 == 1 || (allow_double_bs && bs % 4 == 2)
    } else if pos > min_start && bytes[pos - 1] == b'/' {
        let bs = count_preceding_backslashes(bytes, min_start, pos - 1);
        bs == 0 || bs % 2 == 1 || (allow_double_bs && bs % 4 == 2)
    } else {
        false
    }
}

pub(crate) fn preceded_by_html_slash(bytes: &[u8], min_start: usize, pos: usize, allow_double_bs: bool) -> bool {
    preceded_by_slash_token(bytes, min_start, pos, allow_double_bs)
        || ends_with_html_slash_entity(bytes, min_start, pos).is_some()
}

pub(crate) fn starts_json_container_syntax(bytes: &[u8], open_pos: usize) -> bool {
    let opener = bytes[open_pos];
    let mut k = open_pos + 1;
    while k < bytes.len() && bytes[k].is_ascii_whitespace() && !matches!(bytes[k], b'\r' | b'\n') {
        k += 1;
    }
    let Some(&next) = bytes.get(k) else {
        return false;
    };
    match opener {
        b'{' => matches!(next, b'"' | b'}'),
        b'[' => {
            if matches!(next, b'"' | b'{' | b'[' | b']' | b'-' | b'0'..=b'9') {
                return true;
            }
            for kw in [b"true".as_slice(), b"false".as_slice(), b"null".as_slice()] {
                if bytes[k..].starts_with(kw) {
                    let after = bytes.get(k + kw.len()).copied();
                    if matches!(after, None | Some(b' ' | b'\t' | b',' | b']')) {
                        return true;
                    }
                }
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn has_matching_json_container_end_on_line(bytes: &[u8], open_pos: usize) -> bool {
    let mut k = open_pos;
    let mut depth = 0usize;
    let mut in_string = false;
    while k < bytes.len() {
        let b = bytes[k];
        if in_string {
            if b == b'\\' {
                let bs = count_consecutive_backslashes(bytes, k);
                if bytes.get(k + bs) == Some(&b'"') {
                    if bs.is_multiple_of(2) {
                        in_string = false;
                        if let Some(&after) = bytes.get(k + bs + 1)
                            && !matches!(after, b',' | b']' | b'}' | b':' | b' ' | b'\t')
                        {
                            return false;
                        }
                    }
                    k += bs + 1;
                } else {
                    k += bs;
                }
            } else if b == b'"' {
                in_string = false;
                if let Some(&after) = bytes.get(k + 1)
                    && !matches!(after, b',' | b']' | b'}' | b':' | b' ' | b'\t')
                {
                    return false;
                }
                k += 1;
            } else if matches!(b, b'\r' | b'\n') {
                return false;
            } else {
                k += 1;
            }
        } else {
            match b {
                b'\r' | b'\n' => return false,
                b'"' => {
                    in_string = true;
                    k += 1;
                }
                b'{' | b'[' => {
                    depth += 1;
                    k += 1;
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    k += 1;
                    if depth == 0 {
                        return true;
                    }
                }
                _ => {
                    k += 1;
                }
            }
        }
    }
    false
}

pub(crate) fn starts_csv_doubled_json(slice: &[u8]) -> bool {
    let mut k = 0usize;
    while k < slice.len() && matches!(slice[k], b' ' | b'\t') {
        k += 1;
    }
    let Some(&opener) = slice.get(k) else {
        return false;
    };
    if !matches!(opener, b'{' | b'[') {
        return false;
    }
    k += 1;
    while k < slice.len() && matches!(slice[k], b' ' | b'\t') {
        k += 1;
    }
    slice.get(k..k + 2) == Some(b"\"\"")
}

pub(crate) fn is_markdown_separator_row(trimmed_line: &[u8]) -> bool {
    if !trimmed_line.starts_with(b"|") || trimmed_line.contains(&b'\t') {
        return false;
    }
    let cells = split_markdown_row_cells(trimmed_line);
    !cells.is_empty()
        && cells.iter().all(|raw| {
            let c = raw.trim_ascii();
            if c.is_empty() {
                return false;
            }
            let inner = c.strip_prefix(b":").unwrap_or(c);
            let inner = inner.strip_suffix(b":").unwrap_or(inner);
            !inner.is_empty() && inner.iter().all(|&b| b == b'-')
        })
}

pub(crate) fn ends_with_unescaped_pipe(trimmed_line: &[u8]) -> bool {
    trimmed_line.ends_with(b"|")
        && count_preceding_backslashes(trimmed_line, 0, trimmed_line.len() - 1).is_multiple_of(2)
}

pub(crate) fn is_strict_markdown_table_line(line: &[u8], doc_has_md_separator: bool) -> bool {
    let trimmed = line.trim_ascii();
    if !trimmed.starts_with(b"|") || trimmed.len() < 2 || !ends_with_unescaped_pipe(trimmed) {
        return false;
    }
    doc_has_md_separator || !trimmed.contains(&b'\t')
}

pub(crate) fn document_has_markdown_separator(bytes: &[u8]) -> bool {
    bytes
        .split(|&b| b == b'\n')
        .any(|raw_line| is_markdown_separator_row(raw_line.strip_suffix(b"\r").unwrap_or(raw_line).trim_ascii()))
}
