//! RFC 4180 CSV quoted-field scanner, JSON string context tracker, and opening tag locator.

use serde_json::Value;

use super::*;

pub(crate) fn collect_rfc4180_csv_quoted_content_ranges(
    bytes: &[u8],
    skip_markdown_lines: bool,
    doc_has_md_separator: bool,
) -> Vec<(usize, usize, bool)> {
    if !bytes.contains(&b'"') {
        return Vec::new();
    }
    // Valid JSON documents (compact or multi-line pretty-printed) are never RFC-4180 CSV.
    let trimmed = bytes.trim_ascii();
    if (trimmed.starts_with(b"{") || trimmed.starts_with(b"[")) && serde_json::from_slice::<Value>(trimmed).is_ok() {
        return Vec::new();
    }

    let mut ranges = Vec::new();
    let mut i = 0usize;
    let mut at_field_start = true;
    let mut at_line_start = true;
    let mut record_json_depth = 0usize;
    let mut in_json_string = false;
    let mut last_punct = b'\0';

    while i < bytes.len() {
        if record_json_depth > 0 && in_json_string {
            at_line_start = false;
            match bytes[i] {
                b'\\' => {
                    let bs = count_consecutive_backslashes(bytes, i);
                    if bytes.get(i + bs) == Some(&b'"') {
                        if bs.is_multiple_of(2) {
                            in_json_string = false;
                            last_punct = b'\0';
                        }
                        i += bs + 1;
                    } else {
                        i += bs;
                    }
                }
                b'"' => {
                    in_json_string = false;
                    last_punct = b'\0';
                    i += 1;
                }
                b'\r' => {
                    in_json_string = false;
                    last_punct = b'\0';
                    record_json_depth = 0;
                    at_field_start = true;
                    at_line_start = true;
                    i += if bytes.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
                }
                b'\n' => {
                    in_json_string = false;
                    last_punct = b'\0';
                    record_json_depth = 0;
                    at_field_start = true;
                    at_line_start = true;
                    i += 1;
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }

        if skip_markdown_lines && at_line_start && record_json_depth == 0 {
            if bytes[i] == b' ' {
                i += 1;
                continue;
            }
            if bytes[i] == b'|' {
                let line_end = bytes[i..]
                    .iter()
                    .position(|&c| matches!(c, b'\r' | b'\n'))
                    .map_or(bytes.len(), |rel| i + rel);
                if is_strict_markdown_table_line(&bytes[i..line_end], doc_has_md_separator) {
                    i = line_end;
                    if i < bytes.len() {
                        i += if bytes[i] == b'\r' && bytes.get(i + 1) == Some(&b'\n') {
                            2
                        } else {
                            1
                        };
                    }
                    at_field_start = true;
                    at_line_start = true;
                    last_punct = b'\0';
                    continue;
                }
            }
        }

        if at_field_start && bytes[i] == b'"' && record_json_depth == 0 {
            let content_start = i + 1;
            let mut j = content_start;
            let mut valid_csv_field = false;
            let mut content_end = bytes.len();

            while j < bytes.len() {
                if bytes[j] == b'"' {
                    if bytes.get(j + 1) == Some(&b'"') {
                        j += 2;
                    } else {
                        match bytes.get(j + 1).copied() {
                            None | Some(b',' | b'\r' | b'\n') => {
                                content_end = j;
                                valid_csv_field = true;
                                j += 1;
                                break;
                            }
                            Some(_) => {
                                valid_csv_field = false;
                                break;
                            }
                        }
                    }
                } else {
                    j += 1;
                }
            }

            if valid_csv_field {
                ranges.push((content_start, content_end, true));
                if j >= bytes.len() {
                    break;
                }
                match bytes[j] {
                    b',' => {
                        i = j + 1;
                        at_field_start = true;
                        at_line_start = false;
                    }
                    b'\r' => {
                        i = j + if bytes.get(j + 1) == Some(&b'\n') { 2 } else { 1 };
                        at_field_start = true;
                        at_line_start = true;
                        record_json_depth = 0;
                        in_json_string = false;
                        last_punct = b'\0';
                    }
                    b'\n' => {
                        i = j + 1;
                        at_field_start = true;
                        at_line_start = true;
                        record_json_depth = 0;
                        in_json_string = false;
                        last_punct = b'\0';
                    }
                    _ => {
                        i = j + 1;
                        at_field_start = false;
                        at_line_start = false;
                    }
                }
            } else if j >= bytes.len() && starts_csv_doubled_json(&bytes[content_start..]) {
                ranges.push((content_start, bytes.len(), false));
                break;
            } else {
                at_field_start = false;
                at_line_start = false;
                i += 1;
            }
        } else {
            match bytes[i] {
                b',' => {
                    at_field_start = true;
                    at_line_start = false;
                    last_punct = b',';
                    i += 1;
                }
                b':' => {
                    at_field_start = false;
                    at_line_start = false;
                    last_punct = b':';
                    i += 1;
                }
                b'\n' => {
                    at_field_start = true;
                    at_line_start = true;
                    record_json_depth = 0;
                    in_json_string = false;
                    last_punct = b'\0';
                    i += 1;
                }
                b'\r' => {
                    at_field_start = true;
                    at_line_start = true;
                    record_json_depth = 0;
                    in_json_string = false;
                    last_punct = b'\0';
                    i += if bytes.get(i + 1) == Some(&b'\n') { 2 } else { 1 };
                }
                b'"' => {
                    if record_json_depth > 0 && matches!(last_punct, b'{' | b'[' | b':' | b',') {
                        in_json_string = true;
                    }
                    last_punct = b'\0';
                    at_field_start = false;
                    at_line_start = false;
                    i += 1;
                }
                b'{' | b'[' => {
                    let can_start_json = (at_field_start && record_json_depth == 0)
                        || (record_json_depth > 0 && matches!(last_punct, b'[' | b':' | b','));
                    if can_start_json
                        && starts_json_container_syntax(bytes, i)
                        && (record_json_depth > 0 || has_matching_json_container_end_on_line(bytes, i))
                    {
                        record_json_depth += 1;
                        last_punct = bytes[i];
                    } else {
                        last_punct = b'\0';
                    }
                    at_field_start = false;
                    at_line_start = false;
                    i += 1;
                }
                b'}' | b']' => {
                    record_json_depth = record_json_depth.saturating_sub(1);
                    last_punct = b'\0';
                    at_field_start = false;
                    at_line_start = false;
                    i += 1;
                }
                b if b.is_ascii_whitespace() => {
                    at_field_start = false;
                    at_line_start = false;
                    i += 1;
                }
                _ => {
                    last_punct = b'\0';
                    at_field_start = false;
                    at_line_start = false;
                    i += 1;
                }
            }
        }
    }

    ranges
}

pub(crate) fn is_csv_field_in_json_string(field_slice: &[u8]) -> (bool, usize, bool) {
    let mut k = 0usize;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut string_start = 0usize;
    let mut last_punct = b'\0';
    let mut nested_depth = 0usize;
    let mut nested_in_string = false;
    let mut nested_last_punct = b'\0';

    while k < field_slice.len() {
        if in_string {
            if field_slice[k] == b'\\' {
                let bs = count_consecutive_backslashes(field_slice, k);
                if field_slice.get(k + bs) == Some(&b'"') && field_slice.get(k + bs + 1) == Some(&b'"') {
                    if bs.is_multiple_of(2) {
                        in_string = false;
                        string_start = 0;
                        last_punct = b'\0';
                        nested_depth = 0;
                        nested_in_string = false;
                        nested_last_punct = b'\0';
                    } else if nested_in_string {
                        if bs % 4 == 1 {
                            nested_in_string = false;
                            nested_last_punct = b'\0';
                        }
                    } else if bs % 4 == 1 && nested_depth > 0 && matches!(nested_last_punct, b'{' | b'[' | b':' | b',')
                    {
                        nested_in_string = true;
                        nested_last_punct = b'\0';
                    } else {
                        nested_last_punct = b'\0';
                    }
                    k += bs + 2;
                } else {
                    if bs % 4 == 1 && field_slice.get(k + bs..k + bs + 5) == Some(b"u0022") {
                        if nested_in_string {
                            nested_in_string = false;
                            nested_last_punct = b'\0';
                        } else if nested_depth > 0 && matches!(nested_last_punct, b'{' | b'[' | b':' | b',') {
                            nested_in_string = true;
                            nested_last_punct = b'\0';
                        } else {
                            nested_last_punct = b'\0';
                        }
                    }
                    k += bs;
                }
            } else if field_slice[k] == b'"' && field_slice.get(k + 1) == Some(&b'"') {
                in_string = false;
                string_start = 0;
                last_punct = b'\0';
                nested_depth = 0;
                nested_in_string = false;
                nested_last_punct = b'\0';
                k += 2;
            } else if matches!(field_slice[k], b'\r' | b'\n' | b'\t') {
                in_string = false;
                string_start = 0;
                last_punct = b'\0';
                nested_depth = 0;
                nested_in_string = false;
                nested_last_punct = b'\0';
                if field_slice[k] == b'\t' {
                    depth = 0;
                }
                k += 1;
            } else {
                if !nested_in_string {
                    match field_slice[k] {
                        b'{' | b'[' => {
                            nested_depth += 1;
                            nested_last_punct = field_slice[k];
                        }
                        b'}' | b']' => {
                            nested_depth = nested_depth.saturating_sub(1);
                            nested_last_punct = b'\0';
                        }
                        b':' | b',' => {
                            nested_last_punct = field_slice[k];
                        }
                        c if c.is_ascii_whitespace() => {}
                        _ => {
                            nested_last_punct = b'\0';
                        }
                    }
                }
                k += 1;
            }
        } else if field_slice[k] == b'"' && field_slice.get(k + 1) == Some(&b'"') {
            if depth > 0 && matches!(last_punct, b'{' | b'[' | b':' | b',') {
                in_string = true;
                string_start = k + 2;
            }
            k += 2;
        } else {
            match field_slice[k] {
                b'{' | b'[' => {
                    depth += 1;
                    last_punct = field_slice[k];
                }
                b'}' | b']' => {
                    depth = depth.saturating_sub(1);
                    last_punct = b'\0';
                }
                b':' | b',' => {
                    last_punct = field_slice[k];
                }
                b if b.is_ascii_whitespace() => {}
                _ => {
                    last_punct = b'\0';
                }
            }
            k += 1;
        }
    }

    (in_string, string_start, in_string && nested_in_string)
}

pub(crate) fn check_csv_field_double_escaped(
    lower: &[u8],
    cs: usize,
    rel_string_start: usize,
    in_json_string: bool,
    prev_cursor: usize,
    open_start: usize,
    csv_dbl_state: &mut Option<(usize, usize, bool)>,
) -> bool {
    check_csv_field_double_escaped_with_marker(
        lower,
        cs,
        rel_string_start,
        in_json_string,
        prev_cursor,
        open_start,
        csv_dbl_state,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_csv_field_double_escaped_with_marker(
    lower: &[u8],
    cs: usize,
    rel_string_start: usize,
    in_json_string: bool,
    prev_cursor: usize,
    open_start: usize,
    csv_dbl_state: &mut Option<(usize, usize, bool)>,
    json_marker_prefix: Option<&[u8]>,
) -> bool {
    if !in_json_string {
        *csv_dbl_state = None;
        return false;
    }
    let abs_string_start = cs + rel_string_start;
    let mut dbl = csv_dbl_state
        .is_some_and(|(prev_cs, prev_ss, prev_dbl)| prev_cs == cs && prev_ss == abs_string_start && prev_dbl);
    if !dbl {
        if is_double_escaped_tag_open(lower, open_start) {
            dbl = true;
        } else {
            let gap_start = prev_cursor.max(abs_string_start).min(open_start);
            let at_string_start = prev_cursor <= abs_string_start;
            if has_double_escaped_json_markers_with_marker(
                &lower[gap_start..open_start],
                at_string_start,
                json_marker_prefix,
            ) {
                dbl = true;
            }
        }
    }
    *csv_dbl_state = Some((cs, abs_string_start, dbl));
    dbl
}

pub(crate) struct JsonContextTracker {
    pub(crate) pos: usize,
    pub(crate) depth: usize,
    pub(crate) line_depth: usize,
    pub(crate) in_string: bool,
    pub(crate) in_entity_quote: bool,
    pub(crate) string_start: usize,
    pub(crate) string_double_escaped: bool,
    pub(crate) last_punct: u8,
    pub(crate) seen_non_ws: bool,
    pub(crate) nested_depth: usize,
    pub(crate) nested_in_string: bool,
    pub(crate) nested_last_punct: u8,
    pub(crate) at_line_start: bool,
    pub(crate) on_md_table_line: bool,
    pub(crate) markdown_enabled: bool,
    pub(crate) doc_has_md_separator: bool,
    pub(crate) html_entity_quotes: bool,
}

impl JsonContextTracker {
    pub(crate) fn with_markdown(markdown_enabled: bool) -> Self {
        Self::with_markdown_separator(markdown_enabled, false)
    }

    pub(crate) fn with_html_entities() -> Self {
        let mut tracker = Self::with_markdown_separator(false, false);
        tracker.html_entity_quotes = true;
        tracker
    }

    pub(crate) fn with_markdown_separator(markdown_enabled: bool, doc_has_md_separator: bool) -> Self {
        Self {
            pos: 0,
            depth: 0,
            line_depth: 0,
            in_string: false,
            in_entity_quote: false,
            string_start: 0,
            string_double_escaped: false,
            last_punct: b'\0',
            seen_non_ws: false,
            nested_depth: 0,
            nested_in_string: false,
            nested_last_punct: b'\0',
            at_line_start: true,
            on_md_table_line: false,
            markdown_enabled,
            doc_has_md_separator,
            html_entity_quotes: false,
        }
    }

    pub(crate) fn reset_nested_json(&mut self) {
        self.nested_depth = 0;
        self.nested_in_string = false;
        self.nested_last_punct = b'\0';
    }

    pub(crate) fn mark_double_escaped_gap(&mut self, bytes: &[u8], prev_cursor: usize, open_start: usize) -> bool {
        self.mark_double_escaped_gap_with_marker(bytes, prev_cursor, open_start, None)
    }

    pub(crate) fn mark_double_escaped_gap_with_marker(
        &mut self,
        bytes: &[u8],
        prev_cursor: usize,
        open_start: usize,
        json_marker_prefix: Option<&[u8]>,
    ) -> bool {
        if !self.in_string {
            return false;
        }
        if is_double_escaped_tag_open(bytes, open_start) {
            self.string_double_escaped = true;
        }
        if !self.string_double_escaped {
            let start = prev_cursor.max(self.string_start).min(open_start);
            let at_string_start = prev_cursor <= self.string_start;
            if has_double_escaped_json_markers_with_marker(
                &bytes[start..open_start],
                at_string_start,
                json_marker_prefix,
            ) {
                self.string_double_escaped = true;
            }
        }
        self.string_double_escaped
    }

    pub(crate) fn advance_to(&mut self, bytes: &[u8], target: usize) -> (bool, bool, bool, bool) {
        while self.pos < target && self.pos < bytes.len() {
            if self.in_string {
                let b = bytes[self.pos];
                if b == b'\\' {
                    let bs = count_consecutive_backslashes(bytes, self.pos);
                    if self.in_entity_quote
                        && let Some((HtmlQuoteMode::DoubleEntity, len)) =
                            bytes.get(self.pos + bs..).and_then(match_html_quote_entity)
                    {
                        if bs.is_multiple_of(2) {
                            self.in_string = false;
                            self.in_entity_quote = false;
                            self.string_start = 0;
                            self.string_double_escaped = false;
                            self.last_punct = b'\0';
                            self.reset_nested_json();
                        } else if self.nested_in_string {
                            if bs % 4 == 1 {
                                self.nested_in_string = false;
                                self.nested_last_punct = b'\0';
                            }
                        } else if bs % 4 == 1
                            && self.nested_depth > 0
                            && matches!(self.nested_last_punct, b'{' | b'[' | b':' | b',')
                        {
                            self.nested_in_string = true;
                            self.nested_last_punct = b'\0';
                        } else {
                            self.nested_last_punct = b'\0';
                        }
                        self.pos += bs + len;
                    } else if bytes.get(self.pos + bs) == Some(&b'"') {
                        let is_escaped_quote = !self.in_entity_quote
                            && (bs % 2 == 1 || (self.on_md_table_line && self.line_depth > 0 && bs % 4 == 2));
                        if !self.in_entity_quote && !is_escaped_quote {
                            self.in_string = false;
                            self.in_entity_quote = false;
                            self.string_start = 0;
                            self.string_double_escaped = false;
                            self.last_punct = b'\0';
                            self.reset_nested_json();
                        } else if !self.on_md_table_line {
                            if self.nested_in_string {
                                if bs % 4 == 1 {
                                    self.nested_in_string = false;
                                    self.nested_last_punct = b'\0';
                                }
                            } else if bs % 4 == 1
                                && self.nested_depth > 0
                                && matches!(self.nested_last_punct, b'{' | b'[' | b':' | b',')
                            {
                                self.nested_in_string = true;
                                self.nested_last_punct = b'\0';
                            } else {
                                self.nested_last_punct = b'\0';
                            }
                        }
                        self.pos += bs + 1;
                    } else if self.on_md_table_line && bs % 2 == 1 && bytes.get(self.pos + bs) == Some(&b'|') {
                        self.pos += bs + 1;
                    } else {
                        if !self.on_md_table_line
                            && bs % 4 == 1
                            && bytes.get(self.pos + bs..self.pos + bs + 5) == Some(b"u0022")
                        {
                            if self.nested_in_string {
                                self.nested_in_string = false;
                                self.nested_last_punct = b'\0';
                            } else if self.nested_depth > 0
                                && matches!(self.nested_last_punct, b'{' | b'[' | b':' | b',')
                            {
                                self.nested_in_string = true;
                                self.nested_last_punct = b'\0';
                            } else {
                                self.nested_last_punct = b'\0';
                            }
                        }
                        self.pos += bs;
                    }
                } else if self.in_entity_quote
                    && b == b'&'
                    && let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[self.pos..])
                {
                    self.in_string = false;
                    self.in_entity_quote = false;
                    self.string_start = 0;
                    self.string_double_escaped = false;
                    self.last_punct = b'\0';
                    self.reset_nested_json();
                    self.pos += len;
                } else if !self.in_entity_quote && b == b'"' {
                    self.in_string = false;
                    self.in_entity_quote = false;
                    self.string_start = 0;
                    self.string_double_escaped = false;
                    self.last_punct = b'\0';
                    self.reset_nested_json();
                    self.pos += 1;
                } else if matches!(b, b'\r' | b'\n') {
                    // Raw newlines cannot appear inside valid JSON strings.
                    self.in_string = false;
                    self.in_entity_quote = false;
                    self.string_start = 0;
                    self.string_double_escaped = false;
                    self.line_depth = 0;
                    self.last_punct = b'\0';
                    self.reset_nested_json();
                    self.at_line_start = true;
                    self.on_md_table_line = false;
                    self.pos += 1;
                } else if b == b'\t' {
                    // RFC 8259 forbids raw tabs inside JSON strings; treat as a strict TSV column boundary.
                    self.in_string = false;
                    self.in_entity_quote = false;
                    self.string_start = 0;
                    self.string_double_escaped = false;
                    self.depth = 0;
                    self.line_depth = 0;
                    self.last_punct = b'\0';
                    self.reset_nested_json();
                    self.pos += 1;
                } else if self.on_md_table_line && b == b'|' {
                    self.in_string = false;
                    self.in_entity_quote = false;
                    self.string_start = 0;
                    self.string_double_escaped = false;
                    self.depth = 0;
                    self.line_depth = 0;
                    self.last_punct = b'\0';
                    self.reset_nested_json();
                    self.pos += 1;
                } else {
                    if !self.nested_in_string {
                        match b {
                            b'{' | b'[' => {
                                self.nested_depth += 1;
                                self.nested_last_punct = b;
                            }
                            b'}' | b']' => {
                                self.nested_depth = self.nested_depth.saturating_sub(1);
                                self.nested_last_punct = b'\0';
                            }
                            b':' | b',' => {
                                self.nested_last_punct = b;
                            }
                            c if c.is_ascii_whitespace() => {}
                            _ => {
                                self.nested_last_punct = b'\0';
                            }
                        }
                    }
                    self.pos += 1;
                }
                continue;
            }

            let b = bytes[self.pos];
            if self.at_line_start {
                if b == b' ' {
                    self.pos += 1;
                    continue;
                }
                self.at_line_start = false;
                if b == b'\t' {
                    self.depth = 0;
                    self.line_depth = 0;
                    self.last_punct = b'\0';
                    self.pos += 1;
                    continue;
                }
                if self.markdown_enabled && b == b'|' {
                    let line_end = bytes[self.pos..]
                        .iter()
                        .position(|&c| matches!(c, b'\r' | b'\n'))
                        .map_or(bytes.len(), |rel| self.pos + rel);
                    if is_strict_markdown_table_line(&bytes[self.pos..line_end], self.doc_has_md_separator) {
                        self.on_md_table_line = true;
                        self.seen_non_ws = true;
                        self.depth = 0;
                        self.line_depth = 0;
                        self.last_punct = b'\0';
                        self.pos += 1;
                        continue;
                    }
                }
            }

            match b {
                b'\r' | b'\n' => {
                    self.line_depth = 0;
                    self.at_line_start = true;
                    self.on_md_table_line = false;
                    if self.depth == 0 {
                        self.last_punct = b'\0';
                    }
                }
                b'\t' => {
                    self.depth = 0;
                    self.line_depth = 0;
                    self.last_punct = b'\0';
                }
                b'\\' if self.on_md_table_line => {
                    self.seen_non_ws = true;
                    let bs = count_consecutive_backslashes(bytes, self.pos);
                    if bs % 2 == 1 && bytes.get(self.pos + bs) == Some(&b'|') {
                        self.pos += bs + 1;
                        continue;
                    }
                    self.last_punct = b'\0';
                    self.pos += bs;
                    continue;
                }
                b'|' if self.on_md_table_line => {
                    self.seen_non_ws = true;
                    self.depth = 0;
                    self.line_depth = 0;
                    self.last_punct = b'\0';
                }
                b'{' | b'[' => {
                    self.seen_non_ws = true;
                    self.depth += 1;
                    self.line_depth += 1;
                    self.last_punct = b;
                }
                b'}' | b']' => {
                    self.seen_non_ws = true;
                    self.depth = self.depth.saturating_sub(1);
                    self.line_depth = self.line_depth.saturating_sub(1);
                    self.last_punct = b'\0';
                }
                b':' | b',' => {
                    self.seen_non_ws = true;
                    self.last_punct = b;
                }
                b'"' => {
                    if (!self.seen_non_ws && bytes.trim_ascii().ends_with(b"\""))
                        || (self.depth > 0 && matches!(self.last_punct, b'{' | b'[' | b':' | b','))
                    {
                        self.in_string = true;
                        self.in_entity_quote = false;
                        self.string_start = self.pos + 1;
                        self.string_double_escaped = false;
                    }
                    self.seen_non_ws = true;
                    self.last_punct = b'\0';
                }
                b'&' if self.html_entity_quotes => {
                    if let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[self.pos..]) {
                        if self.depth > 0 && matches!(self.last_punct, b'{' | b'[' | b':' | b',') {
                            self.in_string = true;
                            self.in_entity_quote = true;
                            self.string_start = self.pos + len;
                            self.string_double_escaped = false;
                        }
                        self.seen_non_ws = true;
                        self.last_punct = b'\0';
                        self.pos += len;
                        continue;
                    }
                    if let Some((cp, len)) = parse_html_numeric_char_ref(&bytes[self.pos..]) {
                        match cp {
                            123 | 91 => {
                                self.seen_non_ws = true;
                                self.depth += 1;
                                self.line_depth += 1;
                                self.last_punct = if cp == 123 { b'{' } else { b'[' };
                                self.pos += len;
                                continue;
                            }
                            125 | 93 => {
                                self.seen_non_ws = true;
                                self.depth = self.depth.saturating_sub(1);
                                self.line_depth = self.line_depth.saturating_sub(1);
                                self.last_punct = b'\0';
                                self.pos += len;
                                continue;
                            }
                            _ => {}
                        }
                    }
                    self.seen_non_ws = true;
                    self.last_punct = b'\0';
                }
                c if c.is_ascii_whitespace() => {}
                _ => {
                    self.seen_non_ws = true;
                    self.last_punct = b'\0';
                }
            }
            self.pos += 1;
        }

        (
            self.in_string,
            self.in_string && self.on_md_table_line && self.line_depth > 0,
            self.on_md_table_line,
            self.in_string && self.nested_in_string,
        )
    }
}

pub(crate) fn find_opening_keymaterial_tag(
    bytes: &[u8],
    start: usize,
    allow_double_bs: bool,
) -> Option<OpeningTagMatch> {
    const TAG_NAME: &[u8] = b"keymaterial";
    let mut pos = start;

    while let Some(km_pos) = find_ascii_bytes(bytes, pos, TAG_NAME) {
        let after_name = km_pos + TAG_NAME.len();
        let next_byte = bytes.get(after_name).copied();

        let is_raw_boundary = matches!(next_byte, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
            || bytes[after_name..].starts_with(b"<br>")
            || bytes[after_name..].starts_with(b"\\/")
            || (allow_double_bs && bytes[after_name..].starts_with(b"\\\\/"))
            || starts_with_escaped_ws(&bytes[after_name..], allow_double_bs).is_some()
            || matches!(
                match_json_u00_char(&bytes[after_name..], allow_double_bs),
                Some((b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n', _))
            );
        if is_raw_boundary {
            if let Some(open_start) = ends_with_lt_token(bytes, start, km_pos, allow_double_bs) {
                return Some(OpeningTagMatch {
                    open_start,
                    after_name,
                    syntax: TagSyntax::Raw,
                    opened_with_u003c: bytes.get(open_start) == Some(&b'\\'),
                });
            }
            if km_pos >= start + 3 && bytes[km_pos - 1] == b':' {
                let mut prefix_start = km_pos - 1;
                while prefix_start > start && is_xml_ncname_char(bytes[prefix_start - 1]) {
                    if prefix_start < km_pos - 1
                        && ends_with_lt_token(bytes, start, prefix_start, allow_double_bs).is_some()
                    {
                        break;
                    }
                    prefix_start -= 1;
                }
                if prefix_start < km_pos - 1
                    && let Some(open_start) = ends_with_lt_token(bytes, start, prefix_start, allow_double_bs)
                {
                    return Some(OpeningTagMatch {
                        open_start,
                        after_name,
                        syntax: TagSyntax::Raw,
                        opened_with_u003c: bytes.get(open_start) == Some(&b'\\'),
                    });
                }
            }
        }

        let is_html_boundary = matches!(next_byte, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n'))
            || bytes[after_name..].starts_with(b"<br>")
            || bytes[after_name..].starts_with(b"\\/")
            || (allow_double_bs && bytes[after_name..].starts_with(b"\\\\/"))
            || match_html_gt_entity(&bytes[after_name..]).is_some()
            || match_html_br_entity(&bytes[after_name..]).is_some()
            || match_html_slash_entity(&bytes[after_name..]).is_some()
            || starts_with_escaped_ws(&bytes[after_name..], allow_double_bs).is_some()
            || matches!(
                match_json_u00_char(&bytes[after_name..], allow_double_bs),
                Some((b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n', _))
            );
        if is_html_boundary {
            if let Some(open_start) = ends_with_html_lt_entity(bytes, start, km_pos) {
                return Some(OpeningTagMatch {
                    open_start,
                    after_name,
                    syntax: TagSyntax::HtmlEscaped,
                    opened_with_u003c: false,
                });
            }
            if km_pos >= start + 6 && bytes[km_pos - 1] == b':' {
                let mut prefix_start = km_pos - 1;
                while prefix_start > start && is_xml_ncname_char(bytes[prefix_start - 1]) {
                    if prefix_start < km_pos - 1 && ends_with_html_lt_entity(bytes, start, prefix_start).is_some() {
                        break;
                    }
                    prefix_start -= 1;
                }
                if prefix_start < km_pos - 1
                    && let Some(open_start) = ends_with_html_lt_entity(bytes, start, prefix_start)
                {
                    return Some(OpeningTagMatch {
                        open_start,
                        after_name,
                        syntax: TagSyntax::HtmlEscaped,
                        opened_with_u003c: false,
                    });
                }
            }
        }

        pos = after_name;
    }

    None
}
