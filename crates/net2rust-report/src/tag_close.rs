//! Cached quote-aware XML/HTML tag-close and closing `<keyMaterial>` tag scanners.

use super::*;

pub(crate) fn find_tag_close_quote_aware_cached(
    bytes: &[u8],
    after_name: usize,
    syntax: TagSyntax,
    ctx: TagScanContext,
    unredacted_close_cache: &mut [Option<Option<usize>>; 2],
) -> Option<(usize, usize, bool)> {
    let strict_nested = ctx.in_nested_json_string && !ctx.in_markdown_json_string;
    let in_json_or_u0022 = ctx.in_json_string || ctx.in_decoded_u0022_json_ctx;
    let strict_json_u0022 = ctx.in_decoded_u0022_json_ctx || (ctx.in_json_string && ctx.opened_with_u003c);
    let double_bs_u0022 = ctx.in_double_escaped_json && ctx.allow_double_bs;
    let stop_on_tsv_tab = !ctx.in_csv_field && ctx.allow_tsv_tabs;
    let stop_on_md_pipe = ctx.in_markdown_table_line;
    match syntax {
        TagSyntax::Raw => {
            let tag_has_dbl_u0022_markers = ctx.in_json_string
                && !ctx.in_double_escaped_json
                && has_double_escaped_json_markers_with_marker(&bytes[after_name..], false, None);
            let mut mode = RawQuoteMode::None;
            let mut entity_inner_quotes = 0u8;
            let mut open_containers: Vec<u8> = Vec::new();
            let mut entity_open_containers: Vec<u8> = Vec::new();
            let mut single_saw_json_opener = false;
            let mut single_span = SingleQuoteSpanSummary::default();
            let mut next_close_cache: Option<(usize, Option<bool>)> = None;
            let mut i = after_name;
            while i < bytes.len() {
                let b = bytes[i];
                match mode {
                    RawQuoteMode::None => match b {
                        b'{' | b'[' => {
                            push_json_container_opener(&mut open_containers, b);
                            i += 1;
                        }
                        b'}' | b']' => {
                            pop_json_container_closer(&mut open_containers, b);
                            i += 1;
                        }
                        b'&' if (ctx.in_json_string && ctx.opened_with_u003c)
                            || is_preceded_by_eq(bytes, after_name, i) =>
                        {
                            if let Some((qmode, len)) = match_html_quote_entity(&bytes[i..]) {
                                mode = match qmode {
                                    HtmlQuoteMode::DoubleEntity => RawQuoteMode::HtmlDoubleEntity,
                                    HtmlQuoteMode::SingleEntity => RawQuoteMode::HtmlSingleEntity,
                                    _ => RawQuoteMode::None,
                                };
                                entity_inner_quotes = 0;
                                entity_open_containers.clear();
                                i += len;
                            } else {
                                i += 1;
                            }
                        }
                        b'\'' => {
                            mode = RawQuoteMode::Single;
                            single_saw_json_opener = false;
                            single_span = SingleQuoteSpanSummary::default();
                            next_close_cache = None;
                            i += 1;
                        }
                        b'\\' => {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if bs_count % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                if strict_nested && bs_count % 4 == 1 {
                                    return None;
                                } else if ctx.in_csv_field && ctx.in_json_string && bytes.get(q + 1) == Some(&b'"') {
                                    mode = RawQuoteMode::DoubleCsvJson;
                                    i = q + 2;
                                } else if !ctx.in_csv_field
                                    && !in_json_or_u0022
                                    && bytes.get(q + 1) == Some(&b'"')
                                    && is_preceded_by_eq(bytes, after_name, i)
                                {
                                    return None;
                                } else if in_json_or_u0022
                                    && ctx.in_double_escaped_json
                                    && !ctx.in_markdown_json_string
                                    && !ctx.in_csv_field
                                    && bs_count % 4 == 3
                                    && is_preceded_by_eq(bytes, after_name, i)
                                {
                                    mode = RawQuoteMode::U0022DoubleBs;
                                    i = q + 1;
                                } else if in_json_or_u0022 {
                                    mode = RawQuoteMode::DoubleJson;
                                    i = q + 1;
                                } else if ctx.opened_with_u003c {
                                    mode = RawQuoteMode::U0022Single;
                                    i = q + 1;
                                } else {
                                    i = q;
                                }
                            } else if ctx.in_markdown_json_string
                                && bs_count % 4 == 2
                                && bytes.get(q) == Some(&b'"')
                                && bytes.get(q + 1) != Some(&b'"')
                                && is_preceded_by_eq(bytes, after_name, i)
                            {
                                mode = RawQuoteMode::DoubleMarkdownJson;
                                i = q + 1;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                let u00_match = if ctx.allow_double_bs && bs_count % 4 == 2 {
                                    match_json_u00_char(&bytes[q - 2..], true).map(|(ch, len)| (q - 2, ch, len))
                                } else if bs_count % 2 == 1 {
                                    match_json_u00_char(&bytes[q - 1..], false).map(|(ch, len)| (q - 1, ch, len))
                                } else {
                                    None
                                };
                                if let Some((tok_start, decoded_ch, len)) = u00_match {
                                    match decoded_ch {
                                        b'>' => {
                                            let is_self_closing = preceded_by_slash_token(
                                                bytes,
                                                after_name,
                                                tok_start,
                                                ctx.allow_double_bs,
                                            );
                                            return Some((tok_start, tok_start + len, is_self_closing));
                                        }
                                        b'"' => {
                                            if (strict_nested && len == 6)
                                                || (in_json_or_u0022
                                                    && (len == 6
                                                        || (ctx.in_double_escaped_json
                                                            && ctx.allow_double_bs
                                                            && len == 7)))
                                            {
                                                return None;
                                            }
                                            mode = if len == 7 {
                                                RawQuoteMode::U0022DoubleBs
                                            } else {
                                                RawQuoteMode::U0022Single
                                            };
                                            i = tok_start + len;
                                        }
                                        b'\'' => {
                                            mode = if len == 7 {
                                                RawQuoteMode::U0027DoubleBs
                                            } else {
                                                RawQuoteMode::U0027Single
                                            };
                                            single_span = SingleQuoteSpanSummary::default();
                                            next_close_cache = None;
                                            i = tok_start + len;
                                        }
                                        _ => {
                                            i = tok_start + len;
                                        }
                                    }
                                } else {
                                    i = q;
                                }
                            }
                        }
                        b'"' => {
                            if ctx.in_csv_field {
                                if bytes[i..].starts_with(b"\"\"\"\"") && is_preceded_by_eq(bytes, after_name, i) {
                                    // CSV-doubled empty XML attribute (`attr=""` -> `attr=""""`).
                                    i += 4;
                                } else if bytes.get(i + 1) == Some(&b'"') {
                                    mode = RawQuoteMode::DoubleCsv;
                                    i += 2;
                                } else {
                                    // Un-doubled `"` inside a verified CSV-quoted field marks field end.
                                    return None;
                                }
                            } else if ctx.in_json_string
                                || is_bare_json_delim_quote_at_strict(
                                    bytes,
                                    i,
                                    double_bs_u0022,
                                    stop_on_tsv_tab,
                                    stop_on_md_pipe,
                                    &open_containers,
                                )
                            {
                                return None;
                            } else {
                                mode = RawQuoteMode::DoubleRaw;
                                i += 1;
                            }
                        }
                        b'|' if ctx.in_markdown_table_line => {
                            return None;
                        }
                        b'\t' if !ctx.in_csv_field && ctx.allow_tsv_tabs => {
                            return None;
                        }
                        b'\r' | b'\n' if ctx.in_json_string => {
                            return None;
                        }
                        b'<' if bytes[i..].starts_with(b"<br>") => {
                            if ctx.in_markdown_table_line && ctx.in_json_string {
                                return None;
                            }
                            // Markdown exports convert newlines to `<br>`; skip `<br>` inside an
                            // opening tag so its `>` does not prematurely terminate the tag.
                            i += 4;
                        }
                        b'>' => {
                            let is_self_closing = preceded_by_slash_token(bytes, after_name, i, ctx.allow_double_bs);
                            return Some((i, i + 1, is_self_closing));
                        }
                        _ => i += 1,
                    },
                    RawQuoteMode::Single => {
                        if b == b'\'' {
                            mode = RawQuoteMode::None;
                            i += 1;
                        } else if b == b'&'
                            && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..])
                        {
                            match check_single_quote_breakout(
                                bytes,
                                after_name,
                                i,
                                i + len,
                                false,
                                false,
                                ctx,
                                single_saw_json_opener,
                                &mut single_span,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                Some(true) => return None,
                                Some(false) => {
                                    mode = RawQuoteMode::None;
                                    i += len;
                                }
                                None => {
                                    i += len;
                                }
                            }
                        } else if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            let u0027_match = bytes.get(q..q + 5) == Some(b"u0027")
                                && (((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                    || bs_count % 2 == 1)
                                    || (ctx.in_json_string
                                        && ctx.allow_double_bs
                                        && bs_count % 4 == 2
                                        && unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                            .get_or_insert_with(|| {
                                                last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                            })
                                            .is_some_and(|cs| cs >= q + 5)));
                            if u0027_match {
                                match check_single_quote_breakout(
                                    bytes,
                                    after_name,
                                    i,
                                    q + 5,
                                    false,
                                    true,
                                    ctx,
                                    single_saw_json_opener,
                                    &mut single_span,
                                    unredacted_close_cache,
                                    &mut next_close_cache,
                                ) {
                                    Some(true) => return None,
                                    Some(false) => {
                                        mode = RawQuoteMode::None;
                                        i = q + 5;
                                    }
                                    None => {
                                        i = q + 5;
                                    }
                                }
                            } else if in_json_or_u0022 || ctx.in_markdown_table_line || ctx.opened_with_u003c {
                                if (strict_nested
                                    && bs_count % 4 == 1
                                    && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022")))
                                    || (in_json_or_u0022
                                        && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                            || bs_count % 2 == 1)
                                        && bytes.get(q..q + 5) == Some(b"u0022"))
                                {
                                    return None;
                                } else if ctx.in_json_string
                                    && ctx.in_markdown_json_string
                                    && bs_count % 4 == 2
                                    && bytes.get(q) == Some(&b'"')
                                {
                                    i = q + 1;
                                } else if ctx.in_json_string && bs_count % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                    if ctx.in_csv_field {
                                        if bytes.get(q + 1) == Some(&b'"') {
                                            i = q + 2;
                                        } else {
                                            return None;
                                        }
                                    } else {
                                        i = q + 1;
                                    }
                                } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|')
                                {
                                    i = q + 1;
                                } else {
                                    i = q;
                                }
                            } else {
                                i = q;
                            }
                        } else if (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && b == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                            || (ctx.in_markdown_table_line
                                && ctx.in_json_string
                                && b == b'<'
                                && bytes[i..].starts_with(b"<br>"))
                        {
                            return None;
                        } else {
                            if matches!(b, b'{' | b'[') {
                                single_saw_json_opener = true;
                            }
                            i += 1;
                        }
                    }
                    RawQuoteMode::DoubleRaw => {
                        if b == b'"' {
                            mode = RawQuoteMode::None;
                            i += 1;
                        } else if b == b'\\' && (in_json_or_u0022 || ctx.in_markdown_table_line) {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if in_json_or_u0022
                                && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                    || bs_count % 2 == 1)
                                && bytes.get(q..q + 5) == Some(b"u0022")
                            {
                                return None;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if (ctx.in_markdown_table_line && b == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::DoubleCsv => {
                        if b == b'"' {
                            if bytes.get(i + 1) == Some(&b'"') {
                                mode = RawQuoteMode::None;
                                i += 2;
                            } else {
                                // Un-doubled CSV field-closing quote reached before closing `""`.
                                return None;
                            }
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::DoubleJson => {
                        if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if (strict_nested
                                && bs_count % 4 == 1
                                && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022")))
                                || (in_json_or_u0022
                                    && ((ctx.in_double_escaped_json && ctx.allow_double_bs)
                                        || tag_has_dbl_u0022_markers)
                                    && bs_count % 4 == 2
                                    && bytes.get(q..q + 5) == Some(b"u0022"))
                            {
                                return None;
                            } else if bs_count % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                mode = RawQuoteMode::None;
                                i = q + 1;
                            } else if bs_count % 2 == 1 && bytes.get(q..q + 5) == Some(b"u0022") {
                                if strict_json_u0022 {
                                    return None;
                                }
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\t')
                            || (ctx.in_json_string && matches!(b, b'\r' | b'\n'))
                            || (ctx.in_markdown_table_line
                                && (b == b'|' || (b == b'<' && bytes[i..].starts_with(b"<br>"))))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::DoubleCsvJson => {
                        if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if strict_nested {
                                if bs_count % 4 == 1
                                    && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022"))
                                {
                                    return None;
                                } else if bs_count % 4 == 3
                                    && bytes.get(q) == Some(&b'"')
                                    && bytes.get(q + 1) == Some(&b'"')
                                {
                                    mode = RawQuoteMode::None;
                                    i = q + 2;
                                } else if bs_count % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0022") {
                                    mode = RawQuoteMode::None;
                                    i = q + 5;
                                } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|')
                                {
                                    i = q + 1;
                                } else if bytes.get(q) == Some(&b'"') && bytes.get(q + 1) != Some(&b'"') {
                                    return None;
                                } else {
                                    i = q;
                                }
                            } else if bs_count % 2 == 1
                                && bytes.get(q) == Some(&b'"')
                                && bytes.get(q + 1) == Some(&b'"')
                            {
                                mode = RawQuoteMode::None;
                                i = q + 2;
                            } else if ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                || bs_count % 2 == 1)
                                && bytes.get(q..q + 5) == Some(b"u0022")
                            {
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else if bytes.get(q) == Some(&b'"') && bytes.get(q + 1) != Some(&b'"') {
                                return None;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\r' | b'\n' | b'\t')
                            || (ctx.in_markdown_table_line
                                && (b == b'|' || (b == b'<' && bytes[i..].starts_with(b"<br>"))))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::DoubleMarkdownJson => {
                        if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                mode = RawQuoteMode::None;
                                i = q + 1;
                            } else if bs_count % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0022") {
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\r' | b'\n' | b'\t' | b'|')
                            || (b == b'<' && bytes[i..].starts_with(b"<br>"))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::U0022Single => {
                        if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if strict_nested
                                && bs_count % 4 == 1
                                && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022"))
                            {
                                return None;
                            } else if bs_count % 2 == 1 && bytes.get(q..q + 5) == Some(b"u0022") {
                                if in_json_or_u0022 {
                                    return None;
                                }
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if bs_count % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        mode = RawQuoteMode::None;
                                        i = q + 2;
                                    } else {
                                        return None;
                                    }
                                } else {
                                    mode = RawQuoteMode::None;
                                    i = q + 1;
                                }
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\r' | b'\n' | b'\t')
                            || (ctx.in_markdown_table_line
                                && (b == b'|' || (b == b'<' && bytes[i..].starts_with(b"<br>"))))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::U0022DoubleBs => {
                        if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if strict_nested
                                && bs_count % 4 == 1
                                && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022"))
                            {
                                return None;
                            } else if bs_count % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0022") {
                                if in_json_or_u0022 && ctx.in_double_escaped_json && ctx.allow_double_bs {
                                    return None;
                                }
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                mode = RawQuoteMode::None;
                                i = q + 1;
                            } else if !ctx.in_markdown_json_string && bs_count % 4 == 3 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        mode = RawQuoteMode::None;
                                        i = q + 2;
                                    } else {
                                        return None;
                                    }
                                } else {
                                    mode = RawQuoteMode::None;
                                    i = q + 1;
                                }
                            } else if !ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                return None;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\t')
                            || (ctx.in_json_string && matches!(b, b'\r' | b'\n'))
                            || (ctx.in_markdown_table_line
                                && (b == b'|' || (b == b'<' && bytes[i..].starts_with(b"<br>"))))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::U0027Single => {
                        if b == b'\'' {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + 1,
                                false,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            mode = RawQuoteMode::None;
                            i += 1;
                        } else if b == b'&'
                            && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..])
                        {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + len,
                                false,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                .get_or_insert_with(|| {
                                    last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                })
                                .is_some_and(|cs| cs >= i + len);
                            if close_km_after {
                                if i >= single_span.scanned_until {
                                    single_span = scan_single_quote_span(bytes, i + len, false, ctx);
                                }
                                if single_span.last_bare_gt.is_some_and(|p| p >= i + len) {
                                    return None;
                                }
                            }
                            i += len;
                        } else if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if bs_count % 2 == 1 && bytes.get(q..q + 5) == Some(b"u0027") {
                                if u0027_quote_close_breaks_out(
                                    bytes,
                                    after_name,
                                    q + 5,
                                    false,
                                    ctx,
                                    unredacted_close_cache,
                                    &mut next_close_cache,
                                ) {
                                    return None;
                                }
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if (strict_nested
                                && bs_count % 4 == 1
                                && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022")))
                                || (in_json_or_u0022
                                    && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                        || bs_count % 2 == 1)
                                    && bytes.get(q..q + 5) == Some(b"u0022"))
                            {
                                return None;
                            } else if bs_count % 2 == 1 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        i = q + 2;
                                    } else {
                                        return None;
                                    }
                                } else {
                                    i = q + 1;
                                }
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\r' | b'\n' | b'\t')
                            || (ctx.in_markdown_table_line
                                && (b == b'|' || (b == b'<' && bytes[i..].starts_with(b"<br>"))))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::U0027DoubleBs => {
                        if b == b'\'' {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + 1,
                                false,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            mode = RawQuoteMode::None;
                            i += 1;
                        } else if b == b'&'
                            && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..])
                        {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + len,
                                false,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                .get_or_insert_with(|| {
                                    last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                })
                                .is_some_and(|cs| cs >= i + len);
                            if close_km_after {
                                if i >= single_span.scanned_until {
                                    single_span = scan_single_quote_span(bytes, i + len, false, ctx);
                                }
                                if single_span.last_bare_gt.is_some_and(|p| p >= i + len) {
                                    return None;
                                }
                            }
                            i += len;
                        } else if b == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if strict_nested
                                && bs_count % 4 == 1
                                && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022"))
                            {
                                return None;
                            } else if bs_count % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0027") {
                                if u0027_quote_close_breaks_out(
                                    bytes,
                                    after_name,
                                    q + 5,
                                    false,
                                    ctx,
                                    unredacted_close_cache,
                                    &mut next_close_cache,
                                ) {
                                    return None;
                                }
                                mode = RawQuoteMode::None;
                                i = q + 5;
                            } else if in_json_or_u0022
                                && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                    || bs_count % 2 == 1)
                                && bytes.get(q..q + 5) == Some(b"u0022")
                            {
                                return None;
                            } else if ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                i = q + 1;
                            } else if !ctx.in_markdown_json_string && bs_count % 4 == 3 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        i = q + 2;
                                    } else {
                                        return None;
                                    }
                                } else {
                                    i = q + 1;
                                }
                            } else if !ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                return None;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if matches!(b, b'"' | b'\r' | b'\n' | b'\t')
                            || (ctx.in_markdown_table_line
                                && (b == b'|' || (b == b'<' && bytes[i..].starts_with(b"<br>"))))
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::HtmlDoubleEntity => {
                        if let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[i..]) {
                            mode = RawQuoteMode::None;
                            entity_inner_quotes = 0;
                            entity_open_containers.clear();
                            i += len;
                        } else if matches!(b, b'{' | b'[') {
                            push_json_container_opener(&mut entity_open_containers, b);
                            i += 1;
                        } else if matches!(b, b'}' | b']') {
                            pop_json_container_closer(&mut entity_open_containers, b);
                            i += 1;
                        } else if b == b'\\'
                            && (in_json_or_u0022 || ctx.in_markdown_table_line || !entity_open_containers.is_empty())
                        {
                            let in_ent_json = !entity_open_containers.is_empty();
                            match classify_html_escaped_backslash(bytes, i, after_name, false, in_ent_json, ctx) {
                                HtmlBackslashAction::Abort => return None,
                                HtmlBackslashAction::QuoteToggle(next) => {
                                    if in_json_or_u0022 || in_ent_json {
                                        entity_inner_quotes = entity_inner_quotes.saturating_add(1);
                                        let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                            .get_or_insert_with(|| {
                                                last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                            })
                                            .is_some_and(|cs| cs >= next);
                                        if (entity_inner_quotes >= 2 && close_km_after)
                                            || double_entity_inner_quote_breaks_out(bytes, next, ctx.allow_double_bs)
                                        {
                                            return None;
                                        }
                                    }
                                    i = next;
                                }
                                HtmlBackslashAction::Advance(next) | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                    i = next;
                                }
                            }
                        } else if (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                            || ((in_json_or_u0022 || !entity_open_containers.is_empty())
                                && b == b'"'
                                && count_preceding_backslashes(bytes, 0, i).is_multiple_of(2)
                                && if !entity_open_containers.is_empty() {
                                    !matches!(
                                        scan_json_string_for_quote_hazard(
                                            bytes,
                                            i,
                                            Some(HtmlQuoteMode::DoubleEntity),
                                            double_bs_u0022,
                                            stop_on_tsv_tab,
                                            stop_on_md_pipe,
                                            false,
                                        ),
                                        Ok((_, false))
                                    )
                                } else {
                                    is_uncontained_entity_json_quote_at(bytes, i)
                                })
                            || (ctx.in_markdown_table_line && b == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                        {
                            return None;
                        } else if !ctx.in_csv_field && b == b'"' {
                            entity_inner_quotes = entity_inner_quotes.saturating_add(1);
                            let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                .get_or_insert_with(|| {
                                    last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                })
                                .is_some_and(|cs| cs > i);
                            if (entity_inner_quotes >= 2 && close_km_after)
                                || double_entity_inner_quote_breaks_out(bytes, i + 1, ctx.allow_double_bs)
                            {
                                return None;
                            }
                            i += 1;
                        } else {
                            i += 1;
                        }
                    }
                    RawQuoteMode::HtmlSingleEntity => {
                        if let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..]) {
                            mode = RawQuoteMode::None;
                            entity_inner_quotes = 0;
                            entity_open_containers.clear();
                            i += len;
                        } else if matches!(b, b'{' | b'[') {
                            push_json_container_opener(&mut entity_open_containers, b);
                            i += 1;
                        } else if matches!(b, b'}' | b']') {
                            pop_json_container_closer(&mut entity_open_containers, b);
                            i += 1;
                        } else if b == b'\\'
                            && (in_json_or_u0022 || ctx.in_markdown_table_line || !entity_open_containers.is_empty())
                        {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if ((in_json_or_u0022 || !entity_open_containers.is_empty())
                                && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                    || bs_count % 2 == 1)
                                && bytes.get(q..q + 5) == Some(b"u0027"))
                                || (ctx.in_json_string
                                    && ctx.allow_double_bs
                                    && bs_count % 4 == 2
                                    && bytes.get(q..q + 5) == Some(b"u0027")
                                    && unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                        .get_or_insert_with(|| {
                                            last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                        })
                                        .is_some_and(|cs| cs >= q + 5))
                            {
                                return None;
                            }
                            let in_ent_json = !entity_open_containers.is_empty();
                            match classify_html_escaped_backslash(bytes, i, after_name, false, in_ent_json, ctx) {
                                HtmlBackslashAction::Abort => return None,
                                HtmlBackslashAction::QuoteToggle(next)
                                | HtmlBackslashAction::Advance(next)
                                | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                    i = next;
                                }
                            }
                        } else if (ctx.in_json_string && matches!(b, b'"' | b'\r' | b'\n' | b'\t'))
                            || ((ctx.in_json_string || !ctx.in_csv_field) && b == b'\'')
                            || (ctx.in_markdown_table_line && b == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && b == b'\t')
                        {
                            return None;
                        } else if b == b'"' && count_preceding_backslashes(bytes, 0, i).is_multiple_of(2) {
                            if !entity_open_containers.is_empty() {
                                match scan_json_string_for_quote_hazard(
                                    bytes,
                                    i,
                                    Some(HtmlQuoteMode::SingleEntity),
                                    double_bs_u0022,
                                    stop_on_tsv_tab,
                                    stop_on_md_pipe,
                                    false,
                                ) {
                                    Ok((end, false)) => {
                                        i = end;
                                        continue;
                                    }
                                    Ok((_, true)) | Err(_) => return None,
                                }
                            } else if in_json_or_u0022 && is_uncontained_entity_json_quote_at(bytes, i) {
                                return None;
                            }
                            i += 1;
                        } else {
                            i += 1;
                        }
                    }
                }
            }
            None
        }
        TagSyntax::HtmlEscaped => {
            let mut mode = HtmlQuoteMode::None;
            let mut entity_inner_quotes = 0u8;
            let mut entity_open_containers: Vec<u8> = Vec::new();
            let mut single_saw_json_opener = false;
            let mut single_span = SingleQuoteSpanSummary::default();
            let mut next_close_cache: Option<(usize, Option<bool>)> = None;
            let mut i = after_name;
            while i < bytes.len() {
                match mode {
                    HtmlQuoteMode::None => {
                        if let Some((qmode, len)) = match_html_quote_entity(&bytes[i..]) {
                            mode = qmode;
                            entity_inner_quotes = 0;
                            entity_open_containers.clear();
                            i += len;
                        } else if bytes[i] == b'\'' {
                            mode = HtmlQuoteMode::RawSingle;
                            single_saw_json_opener = false;
                            single_span = SingleQuoteSpanSummary::default();
                            next_close_cache = None;
                            i += 1;
                        } else if bytes[i] == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if ctx.in_json_string || ctx.in_markdown_table_line {
                                match classify_html_escaped_backslash(bytes, i, after_name, true, false, ctx) {
                                    HtmlBackslashAction::Abort => return None,
                                    HtmlBackslashAction::Advance(next) => {
                                        let u00_match = if ctx.allow_double_bs && bs_count % 4 == 2 {
                                            match_json_u00_char(&bytes[q - 2..], true).map(|(ch, len)| (q - 2, ch, len))
                                        } else if bs_count % 2 == 1 {
                                            match_json_u00_char(&bytes[q - 1..], false)
                                                .map(|(ch, len)| (q - 1, ch, len))
                                        } else {
                                            None
                                        };
                                        if let Some((tok_start, decoded_ch, len)) = u00_match {
                                            match decoded_ch {
                                                b'>' => {
                                                    let is_self_closing = preceded_by_html_slash(
                                                        bytes,
                                                        after_name,
                                                        tok_start,
                                                        ctx.allow_double_bs,
                                                    );
                                                    return Some((tok_start, tok_start + len, is_self_closing));
                                                }
                                                b'\'' => {
                                                    mode = if len == 7 {
                                                        HtmlQuoteMode::U0027DoubleBs
                                                    } else {
                                                        HtmlQuoteMode::U0027Single
                                                    };
                                                    single_span = SingleQuoteSpanSummary::default();
                                                    next_close_cache = None;
                                                    i = tok_start + len;
                                                }
                                                _ => {
                                                    i = tok_start + len;
                                                }
                                            }
                                        } else {
                                            i = next;
                                        }
                                    }
                                    HtmlBackslashAction::QuoteToggle(next) => {
                                        mode = HtmlQuoteMode::RawDouble;
                                        i = next;
                                    }
                                    HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                        mode = HtmlQuoteMode::U0022DoubleBs;
                                        i = next;
                                    }
                                }
                            } else {
                                let u00_match = if ctx.allow_double_bs && bs_count % 4 == 2 {
                                    match_json_u00_char(&bytes[q - 2..], true).map(|(ch, len)| (q - 2, ch, len))
                                } else if bs_count % 2 == 1 {
                                    match_json_u00_char(&bytes[q - 1..], false).map(|(ch, len)| (q - 1, ch, len))
                                } else {
                                    None
                                };
                                if let Some((tok_start, decoded_ch, len)) = u00_match {
                                    match decoded_ch {
                                        b'>' => {
                                            let is_self_closing = preceded_by_html_slash(
                                                bytes,
                                                after_name,
                                                tok_start,
                                                ctx.allow_double_bs,
                                            );
                                            return Some((tok_start, tok_start + len, is_self_closing));
                                        }
                                        b'\'' => {
                                            mode = if len == 7 {
                                                HtmlQuoteMode::U0027DoubleBs
                                            } else {
                                                HtmlQuoteMode::U0027Single
                                            };
                                            single_span = SingleQuoteSpanSummary::default();
                                            next_close_cache = None;
                                            i = tok_start + len;
                                        }
                                        _ => {
                                            i = tok_start + len;
                                        }
                                    }
                                } else {
                                    i = q;
                                }
                            }
                        } else if bytes[i] == b'"' {
                            if ctx.in_json_string {
                                return None;
                            }
                            if ctx.in_csv_field {
                                if bytes.get(i + 1) == Some(&b'"') {
                                    mode = HtmlQuoteMode::RawDouble;
                                    i += 2;
                                } else {
                                    return None;
                                }
                            } else {
                                mode = HtmlQuoteMode::RawDouble;
                                i += 1;
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else if bytes[i] == b'<' && bytes[i..].starts_with(b"<br>") {
                            if ctx.in_markdown_table_line && ctx.in_json_string {
                                return None;
                            }
                            i += 4;
                        } else if let Some(br_len) = match_html_br_entity(&bytes[i..]) {
                            if ctx.in_markdown_table_line && ctx.in_json_string {
                                return None;
                            }
                            i += br_len;
                        } else if let Some(gt_len) = match_html_gt_entity(&bytes[i..]) {
                            let is_self_closing = preceded_by_html_slash(bytes, after_name, i, ctx.allow_double_bs);
                            return Some((i, i + gt_len, is_self_closing));
                        } else if bytes[i] == b'>' {
                            let is_self_closing = preceded_by_html_slash(bytes, after_name, i, ctx.allow_double_bs);
                            return Some((i, i + 1, is_self_closing));
                        } else {
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::DoubleEntity => {
                        if let Some((HtmlQuoteMode::DoubleEntity, len)) = match_html_quote_entity(&bytes[i..]) {
                            mode = HtmlQuoteMode::None;
                            entity_inner_quotes = 0;
                            entity_open_containers.clear();
                            i += len;
                        } else if matches!(bytes[i], b'{' | b'[') {
                            push_json_container_opener(&mut entity_open_containers, bytes[i]);
                            i += 1;
                        } else if matches!(bytes[i], b'}' | b']') {
                            pop_json_container_closer(&mut entity_open_containers, bytes[i]);
                            i += 1;
                        } else if bytes[i] == b'\\'
                            && (in_json_or_u0022 || ctx.in_markdown_table_line || !entity_open_containers.is_empty())
                        {
                            let in_ent_json = !entity_open_containers.is_empty();
                            match classify_html_escaped_backslash(bytes, i, after_name, false, in_ent_json, ctx) {
                                HtmlBackslashAction::Abort => return None,
                                HtmlBackslashAction::QuoteToggle(next) => {
                                    if in_json_or_u0022 || in_ent_json {
                                        entity_inner_quotes = entity_inner_quotes.saturating_add(1);
                                        let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                            .get_or_insert_with(|| {
                                                last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                            })
                                            .is_some_and(|cs| cs >= next);
                                        if (entity_inner_quotes >= 2 && close_km_after)
                                            || double_entity_inner_quote_breaks_out(bytes, next, ctx.allow_double_bs)
                                        {
                                            return None;
                                        }
                                    }
                                    i = next;
                                }
                                HtmlBackslashAction::Advance(next) | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                    i = next;
                                }
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'"' | b'\r' | b'\n' | b'\t'))
                            || ((in_json_or_u0022 || !entity_open_containers.is_empty())
                                && bytes[i] == b'"'
                                && count_preceding_backslashes(bytes, 0, i).is_multiple_of(2)
                                && if !entity_open_containers.is_empty() {
                                    !matches!(
                                        scan_json_string_for_quote_hazard(
                                            bytes,
                                            i,
                                            Some(HtmlQuoteMode::DoubleEntity),
                                            double_bs_u0022,
                                            stop_on_tsv_tab,
                                            stop_on_md_pipe,
                                            false,
                                        ),
                                        Ok((_, false))
                                    )
                                } else {
                                    is_uncontained_entity_json_quote_at(bytes, i)
                                })
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else if !ctx.in_csv_field && bytes[i] == b'"' {
                            entity_inner_quotes = entity_inner_quotes.saturating_add(1);
                            let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                .get_or_insert_with(|| {
                                    last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                })
                                .is_some_and(|cs| cs > i);
                            if (entity_inner_quotes >= 2 && close_km_after)
                                || double_entity_inner_quote_breaks_out(bytes, i + 1, ctx.allow_double_bs)
                            {
                                return None;
                            }
                            i += 1;
                        } else {
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::SingleEntity => {
                        if let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..]) {
                            mode = HtmlQuoteMode::None;
                            entity_inner_quotes = 0;
                            entity_open_containers.clear();
                            i += len;
                        } else if matches!(bytes[i], b'{' | b'[') {
                            push_json_container_opener(&mut entity_open_containers, bytes[i]);
                            i += 1;
                        } else if matches!(bytes[i], b'}' | b']') {
                            pop_json_container_closer(&mut entity_open_containers, bytes[i]);
                            i += 1;
                        } else if bytes[i] == b'\\'
                            && (in_json_or_u0022 || ctx.in_markdown_table_line || !entity_open_containers.is_empty())
                        {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if ((in_json_or_u0022 || !entity_open_containers.is_empty())
                                && ((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                    || bs_count % 2 == 1)
                                && bytes.get(q..q + 5) == Some(b"u0027"))
                                || (ctx.in_json_string
                                    && ctx.allow_double_bs
                                    && bs_count % 4 == 2
                                    && bytes.get(q..q + 5) == Some(b"u0027")
                                    && unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                        .get_or_insert_with(|| {
                                            last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                        })
                                        .is_some_and(|cs| cs >= q + 5))
                            {
                                return None;
                            }
                            let in_ent_json = !entity_open_containers.is_empty();
                            match classify_html_escaped_backslash(bytes, i, after_name, false, in_ent_json, ctx) {
                                HtmlBackslashAction::Abort => return None,
                                HtmlBackslashAction::QuoteToggle(next)
                                | HtmlBackslashAction::Advance(next)
                                | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                    i = next;
                                }
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'"' | b'\r' | b'\n' | b'\t'))
                            || ((ctx.in_json_string || !ctx.in_csv_field) && bytes[i] == b'\'')
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else if b_at_html_single_quote_check(bytes, i) {
                            if !entity_open_containers.is_empty() {
                                match scan_json_string_for_quote_hazard(
                                    bytes,
                                    i,
                                    Some(HtmlQuoteMode::SingleEntity),
                                    double_bs_u0022,
                                    stop_on_tsv_tab,
                                    stop_on_md_pipe,
                                    false,
                                ) {
                                    Ok((end, false)) => {
                                        i = end;
                                        continue;
                                    }
                                    Ok((_, true)) | Err(_) => return None,
                                }
                            } else if in_json_or_u0022 && is_uncontained_entity_json_quote_at(bytes, i) {
                                return None;
                            }
                            i += 1;
                        } else {
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::RawSingle => {
                        if bytes[i] == b'\'' {
                            mode = HtmlQuoteMode::None;
                            i += 1;
                        } else if bytes[i] == b'&'
                            && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..])
                        {
                            match check_single_quote_breakout(
                                bytes,
                                after_name,
                                i,
                                i + len,
                                true,
                                false,
                                ctx,
                                single_saw_json_opener,
                                &mut single_span,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                Some(true) => return None,
                                Some(false) => {
                                    mode = HtmlQuoteMode::None;
                                    i += len;
                                }
                                None => {
                                    i += len;
                                }
                            }
                        } else if bytes[i] == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            let u0027_match = bytes.get(q..q + 5) == Some(b"u0027")
                                && (((ctx.in_double_escaped_json && ctx.allow_double_bs && bs_count % 4 == 2)
                                    || bs_count % 2 == 1)
                                    || (ctx.in_json_string
                                        && ctx.allow_double_bs
                                        && bs_count % 4 == 2
                                        && unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                            .get_or_insert_with(|| {
                                                last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                            })
                                            .is_some_and(|cs| cs >= q + 5)));
                            if u0027_match {
                                match check_single_quote_breakout(
                                    bytes,
                                    after_name,
                                    i,
                                    q + 5,
                                    true,
                                    true,
                                    ctx,
                                    single_saw_json_opener,
                                    &mut single_span,
                                    unredacted_close_cache,
                                    &mut next_close_cache,
                                ) {
                                    Some(true) => return None,
                                    Some(false) => {
                                        mode = HtmlQuoteMode::None;
                                        i = q + 5;
                                    }
                                    None => {
                                        i = q + 5;
                                    }
                                }
                            } else if in_json_or_u0022 || ctx.in_markdown_table_line {
                                match classify_html_escaped_backslash(bytes, i, after_name, false, false, ctx) {
                                    HtmlBackslashAction::Abort => return None,
                                    HtmlBackslashAction::Advance(next)
                                    | HtmlBackslashAction::QuoteToggle(next)
                                    | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                        i = next;
                                    }
                                }
                            } else {
                                i = q;
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'"' | b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else {
                            if matches!(bytes[i], b'{' | b'[') {
                                single_saw_json_opener = true;
                            }
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::RawDouble => {
                        if bytes[i] == b'\\' && (ctx.in_json_string || ctx.in_markdown_table_line) {
                            match classify_html_escaped_backslash(bytes, i, after_name, false, false, ctx) {
                                HtmlBackslashAction::Abort => return None,
                                HtmlBackslashAction::Advance(next) | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                    i = next
                                }
                                HtmlBackslashAction::QuoteToggle(next) => {
                                    mode = HtmlQuoteMode::None;
                                    i = next;
                                }
                            }
                        } else if bytes[i] == b'"' {
                            if ctx.in_json_string {
                                return None;
                            }
                            if ctx.in_csv_field {
                                if bytes.get(i + 1) == Some(&b'"') {
                                    mode = HtmlQuoteMode::None;
                                    i += 2;
                                } else {
                                    return None;
                                }
                            } else {
                                mode = HtmlQuoteMode::None;
                                i += 1;
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::U0022DoubleBs => {
                        if bytes[i] == b'\\' && (ctx.in_json_string || ctx.in_markdown_table_line) {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if strict_nested
                                && bs_count % 4 == 1
                                && (bytes.get(q) == Some(&b'"') || bytes.get(q..q + 5) == Some(b"u0022"))
                            {
                                return None;
                            } else if bs_count % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0022") {
                                mode = HtmlQuoteMode::None;
                                i = q + 5;
                            } else if ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                mode = HtmlQuoteMode::None;
                                i = q + 1;
                            } else if !ctx.in_markdown_json_string && bs_count % 4 == 3 && bytes.get(q) == Some(&b'"') {
                                if ctx.in_csv_field {
                                    if bytes.get(q + 1) == Some(&b'"') {
                                        mode = HtmlQuoteMode::None;
                                        i = q + 2;
                                    } else {
                                        return None;
                                    }
                                } else {
                                    mode = HtmlQuoteMode::None;
                                    i = q + 1;
                                }
                            } else if !ctx.in_markdown_json_string && bs_count % 4 == 2 && bytes.get(q) == Some(&b'"') {
                                return None;
                            } else if ctx.in_markdown_table_line && bs_count % 2 == 1 && bytes.get(q) == Some(&b'|') {
                                i = q + 1;
                            } else {
                                i = q;
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'"' | b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::U0027Single => {
                        if bytes[i] == b'\'' {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + 1,
                                true,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            mode = HtmlQuoteMode::None;
                            i += 1;
                        } else if bytes[i] == b'&'
                            && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..])
                        {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + len,
                                true,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                .get_or_insert_with(|| {
                                    last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                })
                                .is_some_and(|cs| cs >= i + len);
                            if close_km_after {
                                if i >= single_span.scanned_until {
                                    single_span = scan_single_quote_span(bytes, i + len, true, ctx);
                                }
                                if single_span.last_bare_gt.is_some_and(|p| p >= i + len) {
                                    return None;
                                }
                            }
                            i += len;
                        } else if bytes[i] == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if bs_count % 2 == 1 && bytes.get(q..q + 5) == Some(b"u0027") {
                                if u0027_quote_close_breaks_out(
                                    bytes,
                                    after_name,
                                    q + 5,
                                    true,
                                    ctx,
                                    unredacted_close_cache,
                                    &mut next_close_cache,
                                ) {
                                    return None;
                                }
                                mode = HtmlQuoteMode::None;
                                i = q + 5;
                            } else if ctx.in_json_string || ctx.in_markdown_table_line {
                                match classify_html_escaped_backslash(bytes, i, after_name, false, false, ctx) {
                                    HtmlBackslashAction::Abort => return None,
                                    HtmlBackslashAction::Advance(next)
                                    | HtmlBackslashAction::QuoteToggle(next)
                                    | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                        i = next;
                                    }
                                }
                            } else {
                                i = q;
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'"' | b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                    HtmlQuoteMode::U0027DoubleBs => {
                        if bytes[i] == b'\'' {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + 1,
                                true,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            mode = HtmlQuoteMode::None;
                            i += 1;
                        } else if bytes[i] == b'&'
                            && let Some((HtmlQuoteMode::SingleEntity, len)) = match_html_quote_entity(&bytes[i..])
                        {
                            if u0027_quote_close_breaks_out(
                                bytes,
                                after_name,
                                i + len,
                                true,
                                ctx,
                                unredacted_close_cache,
                                &mut next_close_cache,
                            ) {
                                return None;
                            }
                            let close_km_after = unredacted_close_cache[usize::from(ctx.allow_double_bs)]
                                .get_or_insert_with(|| {
                                    last_unredacted_closing_km_pos(bytes, after_name, ctx.allow_double_bs)
                                })
                                .is_some_and(|cs| cs >= i + len);
                            if close_km_after {
                                if i >= single_span.scanned_until {
                                    single_span = scan_single_quote_span(bytes, i + len, true, ctx);
                                }
                                if single_span.last_bare_gt.is_some_and(|p| p >= i + len) {
                                    return None;
                                }
                            }
                            i += len;
                        } else if bytes[i] == b'\\' {
                            let bs_count = count_consecutive_backslashes(bytes, i);
                            let q = i + bs_count;
                            if bs_count % 4 == 2 && bytes.get(q..q + 5) == Some(b"u0027") {
                                if u0027_quote_close_breaks_out(
                                    bytes,
                                    after_name,
                                    q + 5,
                                    true,
                                    ctx,
                                    unredacted_close_cache,
                                    &mut next_close_cache,
                                ) {
                                    return None;
                                }
                                mode = HtmlQuoteMode::None;
                                i = q + 5;
                            } else if ctx.in_json_string || ctx.in_markdown_table_line {
                                match classify_html_escaped_backslash(bytes, i, after_name, false, false, ctx) {
                                    HtmlBackslashAction::Abort => return None,
                                    HtmlBackslashAction::Advance(next)
                                    | HtmlBackslashAction::QuoteToggle(next)
                                    | HtmlBackslashAction::U0022DoubleBsOpen(next) => {
                                        i = next;
                                    }
                                }
                            } else {
                                i = q;
                            }
                        } else if (ctx.in_json_string && matches!(bytes[i], b'"' | b'\r' | b'\n' | b'\t'))
                            || (ctx.in_markdown_table_line && bytes[i] == b'|')
                            || (!ctx.in_csv_field && ctx.allow_tsv_tabs && bytes[i] == b'\t')
                        {
                            return None;
                        } else {
                            i += 1;
                        }
                    }
                }
            }
            None
        }
    }
}

#[inline]
pub(crate) fn b_at_html_single_quote_check(bytes: &[u8], i: usize) -> bool {
    bytes[i] == b'"' && count_preceding_backslashes(bytes, 0, i).is_multiple_of(2)
}

pub(crate) fn find_closing_keymaterial_tag(
    bytes: &[u8],
    open_end: usize,
    syntax: TagSyntax,
    allow_double_bs: bool,
) -> Option<(usize, usize)> {
    const TAG_NAME: &[u8] = b"keymaterial";
    let mut pos = open_end;

    while let Some(km_pos) = find_ascii_bytes(bytes, pos, TAG_NAME) {
        let after_km = km_pos + TAG_NAME.len();

        let close_start = match syntax {
            TagSyntax::Raw => {
                if let Some(cs) = ends_with_close_tag_prefix(bytes, open_end, km_pos, allow_double_bs) {
                    Some(cs)
                } else if km_pos >= open_end + 4 && bytes[km_pos - 1] == b':' {
                    let mut prefix_start = km_pos - 1;
                    while prefix_start > open_end && is_xml_ncname_char(bytes[prefix_start - 1]) {
                        if prefix_start < km_pos - 1
                            && ends_with_close_tag_prefix(bytes, open_end, prefix_start, allow_double_bs).is_some()
                        {
                            break;
                        }
                        prefix_start -= 1;
                    }
                    if prefix_start < km_pos - 1 {
                        ends_with_close_tag_prefix(bytes, open_end, prefix_start, allow_double_bs)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            TagSyntax::HtmlEscaped => {
                if let Some(cs) = ends_with_html_close_prefix_with_json(bytes, open_end, km_pos, allow_double_bs) {
                    Some(cs)
                } else if km_pos >= open_end + 7 && bytes[km_pos - 1] == b':' {
                    let mut prefix_start = km_pos - 1;
                    while prefix_start > open_end && is_xml_ncname_char(bytes[prefix_start - 1]) {
                        if prefix_start < km_pos - 1
                            && ends_with_html_close_prefix_with_json(bytes, open_end, prefix_start, allow_double_bs)
                                .is_some()
                        {
                            break;
                        }
                        prefix_start -= 1;
                    }
                    if prefix_start < km_pos - 1 {
                        ends_with_html_close_prefix_with_json(bytes, open_end, prefix_start, allow_double_bs)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
        };

        if let Some(cs) = close_start {
            let mut end = after_km;
            loop {
                if end < bytes.len() && bytes[end].is_ascii_whitespace() {
                    end += 1;
                } else if bytes[end..].starts_with(b"<br>") {
                    end += 4;
                } else if syntax == TagSyntax::HtmlEscaped
                    && let Some(br_len) = match_html_br_entity(&bytes[end..])
                {
                    end += br_len;
                } else if let Some(skip) = starts_with_escaped_ws(&bytes[end..], allow_double_bs) {
                    end += skip;
                } else if let Some((b' ' | b'\t' | b'\r' | b'\n', skip)) =
                    match_json_u00_char(&bytes[end..], allow_double_bs)
                {
                    end += skip;
                } else {
                    break;
                }
            }
            match syntax {
                TagSyntax::Raw => {
                    if end < bytes.len() && bytes[end] == b'>' {
                        return Some((cs, end + 1));
                    }
                    if let Some((b'>', skip)) = match_json_u00_char(&bytes[end..], allow_double_bs) {
                        return Some((cs, end + skip));
                    }
                }
                TagSyntax::HtmlEscaped => {
                    if let Some(gt_len) = match_html_gt_entity(&bytes[end..]) {
                        return Some((cs, end + gt_len));
                    }
                    if end < bytes.len() && bytes[end] == b'>' {
                        return Some((cs, end + 1));
                    }
                    if let Some((b'>', skip)) = match_json_u00_char(&bytes[end..], allow_double_bs) {
                        return Some((cs, end + skip));
                    }
                }
            }
        }

        pos = after_km;
    }

    None
}
