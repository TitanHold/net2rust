//! XML/HTML/CSV/JSON mixed-quote, unicode-escape, and early remediation R4 tests.

use super::*;

#[test]
fn test_r4_mixed_xml_attribute_quote_equivalence_and_render() {
    let bad_mixed: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial attr=\"/\u003e\u0022\u003eMixedQuoteSecret\u003c/keyMaterial\u003e\" /\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0022/\u003e\"\u003eMixedQuoteSecretRev\u003c/keyMaterial\u003e\u0022 /\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr='/\u003e\u0027\u003eMixedSingleU0027Secret\u003c/keyMaterial\u003e' /\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0027/\u003e'\u003eMixedU0027SingleSecret\u003c/keyMaterial\u003e\u0027 /\u003e"}"#,
        br#""{""xml"":""\u003ckeyMaterial attr=\""/\u003e\u0022\u003eCsvMixedSecret\u003c/keyMaterial\u003e\"" /\u003e""}""#,
        br#""{""xml"":""\u003ckeyMaterial attr=\u0022/\u003e\""\u003eCsvMixedRevSecret\u003c/keyMaterial\u003e\u0022 /\u003e""}""#,
        br#"| {"xml":"\\u003ckeyMaterial attr=\\"/\\u003e\\u0022\\u003eMdMixedSecret\\u003c/keyMaterial\\u003e\\" /\\u003e"} |"#,
        br#"| {"xml":"\\u003ckeyMaterial attr=\\u0022/\\u003e\\"\\u003eMdMixedRevSecret\\u003c/keyMaterial\\u003e\\u0022 /\\u003e"} |"#,
        br#"| {"xml":"\\u003ckeyMaterial attr='/\\u003e\\u0027\\u003eMdSingleMixedSecret\\u003c/keyMaterial\\u003e' /\\u003e"} |"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\\"/\\u003e\\u0022\\u003eDoubleEncMixedSecret\\u003c/keyMaterial\\u003e\\\" /\\u003e"}"#,
    ];
    for payload in bad_mixed {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "mixed attribute quote R4 bypass was not caught: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let clean_mixed: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial attr=\u0022\u003e\"/\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\"\u003e\u0022/\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial attr='\u003e\u0027/\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0027\u003e'/\u003eok"}"#,
        br#""{""xml"":""\u003ckeyMaterial attr=\""\u003e\u0022/\u003eok""}""#,
        br#""{""xml"":""\u003ckeyMaterial attr=\u0022\u003e\""/\u003eok""}""#,
        br#"| {"xml":"\\u003ckeyMaterial attr=\\"\\u003e\\u0022/\\u003eok"} |"#,
        br#"| {"xml":"\\u003ckeyMaterial attr=\\u0022\\u003e\\"/\\u003eok"} |"#,
        br#"| {"xml":"\\u003ckeyMaterial attr='\\u003e\\u0027/\\u003eok"} |"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\\"\\u003e\\u0022/\\u003eok"}"#,
    ];
    for payload in clean_mixed {
        assert_r4_clean_bytes(payload).unwrap_or_else(|e| {
            panic!(
                "clean mixed attribute quote payload rejected {}: {e}",
                String::from_utf8_lossy(payload)
            )
        });
    }

    // Broken/prefixed mixed-quote JSON in render_report across all 7 formats.
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let broken_cases = [
        (
            "MixedBrokenSecret",
            r#"body={"xml":"\u003ckeyMaterial attr=\"/\u003e\u0022\u003eMixedBrokenSecret\u003c/keyMaterial\u003e\" /\u003e"#,
        ),
        (
            "MixedSingleU0027Secret",
            r#"body={"xml":"\u003ckeyMaterial attr='/\u003e\u0027\u003eMixedSingleU0027Secret\u003c/keyMaterial\u003e' /\u003e"#,
        ),
    ];
    for (secret, raw_cell) in broken_cases {
        let schema = TableSchema::new(
            "capture.http",
            "HTTP",
            vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(raw_cell.to_string())])],
            total_rows: 1,
        };
        for fmt in all_formats {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "missing [REDACTED] in {fmt:?}: {out}"
            );
        }
    }
}

#[test]
fn test_r4_four_backslash_u00_and_slash_parity() {
    let bad_four_bs: &[&[u8]] = &[
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0022a\\\\u0022/>Secret\\u003c/keyMaterial\\u003e"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0022a\\\\u0022/\\u003e\\u0022\\u003eFourBsSecret\\u003c/keyMaterial\\u003e"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0027a\\\\u0027/\\u003e\\u0027\\u003eFourBsSingleSecret\\u003c/keyMaterial\\u003e"}"#,
        // 4-backslash `\\\\u002f` and `\\\\/` must NOT be treated as self-closing `/`
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0022a\\u0022\\\\u002f\\u003eSecret\\u003c/keyMaterial\\u003e"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0022a\\u0022\\\\/\\u003eSecret\\u003c/keyMaterial\\u003e"}"#,
        // 4-backslash `\\\\u003c` must NOT close a real `\\u003ckeyMaterial` (results in truncated tag error)
        br#"{"xml":"\\u003ckeyMaterial\\u003eSecret\\\\u003c/keyMaterial\\u003e"}"#,
    ];
    for payload in bad_four_bs {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "4-backslash parity R4 bypass was not caught: {}",
            String::from_utf8_lossy(payload)
        );
    }

    // Literal `\\\\u003ckeyMaterial` is NOT an opening `<keyMaterial>` tag!
    assert_r4_clean_bytes(br#"{"xml":"\\\\u003ckeyMaterial\\u003eLiteralText\\\\u003c/keyMaterial\\u003e"}"#)
        .expect("4-backslash literal \\\\u003c must not be mistaken for <keyMaterial>");

    // Broken/prefixed 4-backslash payload in render_report across all 7 formats.
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let raw_cell = r#"body={"xml":"\\u003ckeyMaterial attr=\\u0022a\\\\u0022/\\u003e\\u0022\\u003eFourBsBrokenSecret\\u003c/keyMaterial\\u003e"#;
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
    );
    let data = TableData {
        schema,
        rows: vec![Row::new(1, vec![CellValue::Text(raw_cell.to_string())])],
        total_rows: 1,
    };
    for fmt in all_formats {
        let rendered = render_report(&data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for 4-backslash payload: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !out.contains("FourBsBrokenSecret"),
            "leaked FourBsBrokenSecret in {fmt:?}: {out}"
        );
        assert!(
            contains_redacted_marker(&out, fmt),
            "missing [REDACTED] in {fmt:?}: {out}"
        );
    }
}

#[test]
fn test_r4_csv_unclosed_brace_or_bracket_in_col1_before_quoted_col2() {
    let schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![
            ColumnDef::new("c1", "C1", ColumnType::Text),
            ColumnDef::new("c2", "C2", ColumnType::Text),
        ],
    );
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };

    for col1 in ["{foo", "[foo", "a=1{foo", "{unclosed", "[unclosed", "[123", "[true"] {
        let leak_data = TableData {
            schema: schema.clone(),
            rows: vec![Row::new(
                1,
                vec![
                    CellValue::Text(col1.to_string()),
                    CellValue::Text(r#"<keyMaterial attr="a/>">UnclosedBraceCsvSecret</keyMaterial>"#.to_string()),
                ],
            )],
            total_rows: 1,
        };
        let unredacted_csv = render_report(&leak_data, ExportFormat::Csv, &unredacted_opts).unwrap();
        assert!(
            assert_r4_clean_bytes(&unredacted_csv).is_err(),
            "unclosed '{col1}' in col1 caused CSV col2 R4 bypass: {}",
            String::from_utf8_lossy(&unredacted_csv)
        );

        let clean_data = TableData {
            schema: schema.clone(),
            rows: vec![Row::new(
                1,
                vec![
                    CellValue::Text(col1.to_string()),
                    CellValue::Text(r#"<keyMaterial attr=">"/>ok"#.to_string()),
                ],
            )],
            total_rows: 1,
        };
        let clean_csv = render_report(&clean_data, ExportFormat::Csv, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("clean render_report(Csv) failed after '{col1}': {e}"));
        assert_r4_clean_bytes(&clean_csv).unwrap_or_else(|e| {
            panic!(
                "assert_r4_clean_bytes rejected clean CSV after '{col1}': {e}: {}",
                String::from_utf8_lossy(&clean_csv)
            )
        });
    }
}

#[test]
fn test_r4_iter8_three_bs_single_layer_and_double_escaped_single_u0027() {
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];

    // Finding 1: bs_count % 4 == 3 (`\\\"`) on single-layer JSON must enter DoubleJson, not U0022DoubleBs.
    let bad_three_bs: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial attr=\\\"x\\u0022/\u003e\\\"\u003eThreeBsBypassSecret\u003c/keyMaterial\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\\\"x\\u0022/\u003e\\\"\u003eThreeBsBrokenSecret\u003c/keyMaterial\u003e"#,
    ];
    for payload in bad_three_bs {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "3-bs single-layer JSON bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    // Clean single-layer JSON with `\\\"` and literal `\\u0022` inside must pass.
    assert_r4_clean_bytes(br#"{"xml":"\u003ckeyMaterial attr=\\\"x\\u0022\u003e\\\"\u002f\u003eok"}"#)
        .expect("clean single-layer JSON with \\\\\\\" and literal \\\\u0022 must pass");

    // Finding 2: RawQuoteMode::Single `\\u0027` in non-Markdown double-escaped JSON.
    let bad_double_single_u0027: &[&[u8]] = &[
        br#"{"outer":"{\"xml\":\"<keyMaterial attr='/\u003e\\u0027>DoubleSingleU0027Secret</keyMaterial>' />\"}"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr='/\\u003e\\u0027\\u003eDirectDoubleU0027Secret\\u003c/keyMaterial\\u003e' /\\u003e"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr='a\\u0027\\u003eSingleDoubleBsSecret\\u003c/keyMaterial\\u003e'/\\u003e"}"#,
    ];
    for payload in bad_double_single_u0027 {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "double-escaped Single \\\\u0027 bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    // Critical clean invariants for single-layer literal `\\u0027` and double-escaped `\\u0027`.
    let clean_single_u0027: &[&[u8]] = &[
        br#"{"xml":"<keyMaterial attr='a\\u0027b/>'/>ok"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr='a\\u0027/\\u003eok"}"#,
    ];
    for payload in clean_single_u0027 {
        assert_r4_clean_bytes(payload).unwrap_or_else(|e| {
            panic!(
                "clean Single \\\\u0027 payload rejected {}: {e}",
                String::from_utf8_lossy(payload)
            )
        });
    }

    // render_report across all 7 formats for broken 3-bs single-layer JSON (both closed and unclosed) and broken double-escaped \\u0027.
    let render_cases = [
        (
            "ThreeBsBrokenSecret",
            r#"body={"xml":"\u003ckeyMaterial attr=\\\"x\\u0022/\u003e\\\"\u003eThreeBsBrokenSecret\u003c/keyMaterial\u003e"#,
        ),
        (
            "ThreeBsClosedSecret",
            r#"body={"xml":"\u003ckeyMaterial attr=\\\"x\\u0022/\u003e\\\"\u003eThreeBsClosedSecret\u003c/keyMaterial\u003e"}"#,
        ),
        (
            "BrokenDoubleSingleU0027Secret",
            r#"body={"xml":"\\u003ckeyMaterial attr='/\\u003e\\u0027\\u003eBrokenDoubleSingleU0027Secret\\u003c/keyMaterial\\u003e' /\\u003e"#,
        ),
    ];
    for (secret, raw_cell) in render_cases {
        let schema = TableSchema::new(
            "capture.http",
            "HTTP",
            vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(raw_cell.to_string())])],
            total_rows: 1,
        };
        for fmt in all_formats {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "missing [REDACTED] in {fmt:?}: {out}"
            );
        }
    }
}

#[test]
fn test_r4_iter8_double_csv_json_gating_html_entities_and_markdown_edge_cases() {
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];

    // Finding 3: DoubleCsvJson CSV-only gating & Markdown `|` termination.
    let bad_csv_json_gating: &[&[u8]] = &[
        br#"| <keyMaterial attr=\""x | >MdCsvJsonPipeSecret</keyMaterial>\"" /> |"#,
        br#"<keyMaterial attr=\""x>RawCsvJsonSecret</keyMaterial>\"" />"#,
        br#"| {"a":"<keyMaterial attr=\""x | >MdJsonCsvPipeSecret</keyMaterial>\"" />"} |"#,
    ];
    for payload in bad_csv_json_gating {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "DoubleCsvJson gating leak bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
    );
    let raw_u003c_data = TableData {
        schema: schema.clone(),
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(
                r#"\u003ckeyMaterial attr=\""x/>RawU003cCsvJsonSecret\u003c/keyMaterial\u003e\"" /\u003e"#.to_string(),
            )],
        )],
        total_rows: 1,
    };
    for fmt in all_formats {
        let rendered = render_report(&raw_u003c_data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for RawU003cCsvJsonSecret: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !out.contains("RawU003cCsvJsonSecret"),
            "leaked RawU003cCsvJsonSecret in {fmt:?}: {out}"
        );
        assert!(
            contains_redacted_marker(&out, fmt),
            "missing [REDACTED] in {fmt:?}: {out}"
        );
    }

    // Finding 4: Html / HtmlVertical `escape_html` (`&quot;`) on `\u003c` payloads.
    let clean_html_data = TableData {
        schema: schema.clone(),
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(
                r#"body={"a":"\u003ckeyMaterial attr=\"a\u003eb\"/\u003eok"}"#.to_string(),
            )],
        )],
        total_rows: 1,
    };
    for fmt in [ExportFormat::Html, ExportFormat::HtmlVertical] {
        let rendered = render_report(&clean_html_data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("clean render_report({fmt:?}) failed for \\u003c + &quot;: {e}"));
        assert_r4_clean_bytes(&rendered)
            .unwrap_or_else(|e| panic!("assert_r4_clean_bytes rejected clean {fmt:?} output: {e}"));
    }

    let bad_html_fragments: &[&[u8]] = &[
        br#"<tr><td>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eHtmlQuotBypassSecret\u003c/keyMaterial\u003e</td></tr>"#,
        br#"<tr><th>Payload</th><td>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eHtmlQuotBypassSecret\u003c/keyMaterial\u003e</td></tr>"#,
    ];
    for html in bad_html_fragments {
        assert!(
            assert_r4_clean_bytes(html).is_err(),
            "HTML &quot; leak bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(html)
        );
    }

    // Finding 5: Markdown `\\\\u003c` double-encoded JSON, `| ` prefix non-over-redaction, `<br>`, and leading whitespace.
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };
    let md_double_enc_data = TableData {
        schema: schema.clone(),
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(
                r#"{"xml":"\\u003ckeyMaterial attr=\\u0022/\\u003e\\u0022\\u003eMdRealDblSecret\\u003c/keyMaterial\\u003e"}"#
                    .to_string(),
            )],
        )],
        total_rows: 1,
    };
    let md_leaked = render_report(&md_double_enc_data, ExportFormat::Markdown, &unredacted_opts).unwrap();
    assert!(
        assert_r4_clean_bytes(&md_leaked).is_err(),
        "real guap-export Markdown double-encoded JSON bypassed assert_r4_clean_bytes: {}",
        String::from_utf8_lossy(&md_leaked)
    );
    assert!(
        assert_r4_clean_bytes(
            br#"| {"xml":"\\\\u003ckeyMaterial attr=\\\\u0022a\\\\\\\\u0022/\\\\u003e\\\\u0022\\\\u003eMdFourBsSecret\\\\u003c/keyMaterial\\\\u003e"} |"#
        )
        .is_err()
    );

    let clean_pipe_data = TableData {
        schema,
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(r#"| <keyMaterial attr="a|b"/>ok"#.to_string())],
        )],
        total_rows: 1,
    };
    for fmt in all_formats {
        let rendered = render_report(&clean_pipe_data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for clean | prefix: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "clean | <keyMaterial attr=\"a|b\"/>ok was falsely redacted in {fmt:?}: {out}"
        );
    }

    let bad_md_br_and_lead_ws: &[&[u8]] = &[
        br#"| {"a":"<keyMaterial attr=\\"x<br>>MdBrSecret</keyMaterial>\\" />"} |"#,
        br#"| {"a":"<keyMaterial attr='x<br>>MdBrSqSecret</keyMaterial>' />"} |"#,
        br#" "<keyMaterial attr='x" />LeadSpaceSecret</keyMaterial>' />" "#,
    ];
    for payload in bad_md_br_and_lead_ws {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "Markdown <br> or leading-space JSON string bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }
}

#[test]
fn test_r4_iter9_t1_t2_t3_nested_json_inner_quote_termination() {
    // T1: RawQuoteMode::Single nested JSON `\"` leak (Iter 8 R1-F1)
    let t1_payload =
        r#"body={"outer":"{\"xml\":\"<keyMaterial attr='a\",\"x\":\"'/>LeakBrokenInnerSecret</keyMaterial>\""#;
    assert!(assert_r4_clean_bytes(t1_payload.as_bytes()).is_err());
    let t1_data = single_cell_table(t1_payload);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&t1_data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(!out.contains("LeakBrokenInnerSecret"), "leaked in {fmt:?}: {out}");
        assert!(
            contains_redacted_marker(&out, fmt),
            "missing [REDACTED] in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }

    // T2: Valid outer JSON + U0022Single / U0027Single nested `\"`
    let t2_valid_outer =
        r#"{"outer":"{\"xml\":\"<keyMaterial attr='a\",\"x\":\"'/>LeakValidInnerSecret</keyMaterial>\"}"}"#;
    assert!(assert_r4_clean_bytes(t2_valid_outer.as_bytes()).is_err());
    let t2_valid_data = single_cell_table(t2_valid_outer);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&t2_valid_data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            contains_redacted_marker(&out, fmt),
            "missing [REDACTED] in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }

    let t2_cases = [
        (
            "LeakNestedU0027",
            r#"body={"outer":"{\"xml\":\"<keyMaterial attr=\\u0027a\",\"x\":\"\\u0027/>LeakNestedU0027</keyMaterial>\""#,
        ),
        (
            "LeakNestedU0022",
            r#"body={"outer":"{\"xml\":\"<keyMaterial attr=\u0022a\",\"x\":\"\u0022/>LeakNestedU0022</keyMaterial>\""#,
        ),
        (
            "LeakArrayU0022Secret",
            r#"body={"outer":"[\"<keyMaterial attr='a\u0022,1,'/>LeakArrayU0022Secret</keyMaterial>\""#,
        ),
        (
            "LeakUnquotedSecret",
            r#"body={"outer":"{\"xml\":\"<keyMaterial attr=a\",\"x\":\" />LeakUnquotedSecret</keyMaterial>\""#,
        ),
    ];
    for (secret, payload) in t2_cases {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "T2 bypass for {secret}: {payload}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // T3: Clean nested JSON `\\\"` inside single-quoted <keyMaterial>
    let t3_clean = [
        r#"{"outer":"{\"xml\":\"<keyMaterial attr='a\\\"b/>'/>ok\"}"}"#,
        r#"body={"outer":"{\"xml\":\"<keyMaterial attr='a\\\"b/>'/>ok\""#,
    ];
    for payload in t3_clean {
        assert_r4_clean_bytes(payload.as_bytes()).unwrap();
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "over-redacted {payload} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
}

#[test]
fn test_r4_iter9_t4_t5_non_corrupting_json_and_key_sanitization() {
    // T4: Clean JSON `\u0022` / `\u0027` / `\u003e` not corrupted (Iter 8 R1-F2)
    let t4_clean = [
        r#"{"xml":"<keyMaterial attr=\"x>\u0022/>ok"}"#,
        r#"{"xml":"<keyMaterial attr='x>\u0027/>ok"}"#,
        r#"{"outer":"{\"xml\":\"<keyMaterial attr=\\\"x>\\u0022/>ok\"}"}"#,
        r#"body={"xml":"<keyMaterial attr=\"x>\u0022/>ok"}"#,
        r#"body={"xml":"<keyMaterial attr=\"x>\u0022/>ok""#,
    ];
    for payload in t4_clean {
        assert_r4_clean_bytes(payload.as_bytes())
            .unwrap_or_else(|e| panic!("T4 clean payload rejected {payload}: {e}"));
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("T4 render_report({fmt:?}) failed for {payload}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "T4 false [REDACTED] in {fmt:?}: {out}"
            );
            if fmt == ExportFormat::Json {
                let parsed: Value = serde_json::from_slice(&rendered).unwrap();
                assert_eq!(parsed[0]["payload"].as_str().unwrap(), payload);
            } else if fmt == ExportFormat::Jsonl {
                let parsed: Value = serde_json::from_slice(&rendered).unwrap();
                assert_eq!(parsed["payload"].as_str().unwrap(), payload);
            }
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // T5: Clean XML attr containing valid JSON `{...}` + JSON key leak
    let t5_clean_raw = r#"<keyMaterial attr='{"a":1}'/>ok"#;
    assert_r4_clean_bytes(t5_clean_raw.as_bytes()).unwrap();
    let t5_clean_json = r#"{"xml":"<keyMaterial attr='{\"a\":1}'/>ok"}"#;
    assert_r4_clean_bytes(t5_clean_json.as_bytes()).unwrap();
    for cell in [t5_clean_raw, t5_clean_json] {
        let data = single_cell_table(cell);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "T5 false [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    let t5_key_leak = r#"{"<keyMaterial>KeySecret</keyMaterial>":"ok"}"#;
    assert!(assert_r4_clean_bytes(t5_key_leak.as_bytes()).is_err());
    let mut detail_opts = ReportOptions::default();
    detail_opts.export.include_detail_json = true;
    let t5_key_data = TableData {
        schema: TableSchema::new(
            "capture.http",
            "HTTP",
            vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
        ),
        rows: vec![
            Row::new(1, vec![CellValue::Text(t5_key_leak.to_string())])
                .with_detail_json(json!({"<keyMaterial>DetailKeySecret</keyMaterial>": "ok"})),
        ],
        total_rows: 1,
    };
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&t5_key_data, fmt, &detail_opts).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(!out.contains("KeySecret"), "T5 leaked key in {fmt:?}: {out}");
        assert!(
            !out.contains("DetailKeySecret"),
            "T5 leaked detail key in {fmt:?}: {out}"
        );
        assert!(
            contains_redacted_marker(&out, fmt),
            "T5 missing [REDACTED] in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
}

#[test]
fn test_r4_iter9_t6_t7_html_escaped_numeric_and_case_insensitive_entities() {
    // T6: HtmlEscaped numeric/case-insensitive quote entities (Iter 8 C1-F1)
    let t6_render_cases = [
        (
            "RenderDec34Secret",
            "&lt;keyMaterial attr=&#34;a/&gt;&#34;&gt;RenderDec34Secret&lt;/keyMaterial&gt;",
        ),
        (
            "RenderX22Secret",
            "&lt;keyMaterial attr=&#x22;a/&gt;&#x22;&gt;RenderX22Secret&lt;/keyMaterial&gt;",
        ),
        (
            "RenderUpperX22Secret",
            "&lt;keyMaterial attr=&#X22;a/&gt;&#X22;&gt;RenderUpperX22Secret&lt;/keyMaterial&gt;",
        ),
        (
            "RenderPadDec34Secret",
            "&lt;keyMaterial attr=&#0034;a/&gt;&#0034;&gt;RenderPadDec34Secret&lt;/keyMaterial&gt;",
        ),
        (
            "RenderUpperX27Secret",
            "&lt;keyMaterial attr=&#X27;a/&gt;&#X27;&gt;RenderUpperX27Secret&lt;/keyMaterial&gt;",
        ),
        (
            "RenderMixSecret",
            "&lt;keyMaterial attr=&quot;a&#34; x=&#34;/&gt;&#34;&gt;RenderMixSecret&lt;/keyMaterial&gt;",
        ),
    ];
    for (secret, payload) in t6_render_cases {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "T6 direct bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "T6 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "T6 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    let t6_direct_bad: &[&[u8]] = &[
        b"<p>&lt;keyMaterial attr=&#34;a/&gt;&#34;&gt;RawDec34Secret&lt;/keyMaterial&gt;</p>",
        b"<p>&lt;keyMaterial attr=&#x22;a/&gt;&#x22;&gt;RawX22Secret&lt;/keyMaterial&gt;</p>",
        b"<tr><td>&amp;lt;keyMaterial attr=&amp;#34;a/&amp;gt;&amp;#34;&amp;gt;TdDblDec34Secret&amp;lt;/keyMaterial&amp;gt;</td></tr>",
        br#"{"xml":"&lt;keyMaterial attr=&#34;a/&gt;&#34;&gt;JsonDec34Secret&lt;/keyMaterial&gt;"}"#,
    ];
    for bad in t6_direct_bad {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "T6 direct HTML-escaped leak bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }

    // T7: Clean HtmlEscaped numeric quote entities invariant
    let t7_clean = [
        "&lt;keyMaterial attr=&#34;a&gt;b&#34;/&gt;ok",
        "&lt;keyMaterial attr=&#x22;a&gt;b&#x22;/&gt;ok",
        "&lt;keyMaterial attr=&#X27;a&gt;b&#X27;/&gt;ok",
        "&lt;keyMaterial attr=&#0034;a&gt;b&#0034;/&gt;ok",
    ];
    for payload in t7_clean {
        assert_r4_clean_bytes(payload.as_bytes()).unwrap();
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "T7 false [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
}

#[test]
fn test_r4_iter9_t8_t9_t10_streaming_html_attributes_splitting_and_fragments() {
    // T8: HTML open-tag attributes (Iter 8 C1-F2)
    let t8_bad: &[&[u8]] = &[
        br#"<td title="<keyMaterial>HtmlTdAttrSecret</keyMaterial>">ok</td>"#,
        br#"<th data-x="<keyMaterial>HtmlThAttrSecret</keyMaterial>">ok</th>"#,
        br#"<tr><td>ok</td></tr><h1 title="<keyMaterial>HtmlH1AttrSecret</keyMaterial>">ok</h1>"#,
        br#"<tr><td>ok</td></tr><code title="<keyMaterial>HtmlCodeAttrSecret</keyMaterial>">ok</code>"#,
        br#"<tr><td>ok</td></tr><td title="&lt;keyMaterial attr=&#34;/&gt;&#34;&gt;HtmlAttrEscSecret&lt;/keyMaterial&gt;">ok</td>"#,
    ];
    for bad in t8_bad {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "T8 HTML attribute leak bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }

    // T9: HTML tag-splitting <keyMaterial attr="a<td>"> (Iter 8 C1-F2)
    assert!(
        assert_r4_clean_bytes(br#"<keyMaterial attr="a<td>" >HtmlTdInAttrSecret</keyMaterial>b</td>" />"#).is_err()
    );
    assert!(
        assert_r4_clean_bytes(br#"<keyMaterial attr="a<th>" >HtmlThInAttrSecret</keyMaterial>b</th>" />"#).is_err()
    );
    assert!(
        assert_r4_clean_bytes(br#"<div><keyMaterial attr="a<td>" >HtmlTdInAttrSecret</keyMaterial>b</td></div>"#)
            .is_err()
    );
    assert_r4_clean_bytes(br#"<keyMaterial attr="a<td>" />ok"#).unwrap();
    assert_r4_clean_bytes(br#"<td><keyMaterial attr="a<td>" />ok</td>"#).unwrap();

    // T10: Unclosed <tr><td> + <textarea> + <p> &quot;+\u003c (Iter 8 R1-F3 & C1-F2)
    let t10_bad: &[&[u8]] = &[
        br#"<tr><td>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eUnclosedOnlyTdSecret\u003c/keyMaterial\u003e"#,
        br#"<html><body><textarea>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eTextareaQuotSecret\u003c/keyMaterial\u003e&quot;}</textarea></body></html>"#,
        br#"<p>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003ePQuotSecret\u003c/keyMaterial\u003e&quot;}</p>"#,
    ];
    for bad in t10_bad {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "T10 HTML fragment leak bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }
    let t10_clean: &[&[u8]] = &[
        br#"<tr><td>{&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;a\u003eb\&quot;/\u003eok&quot;}"#,
        br#"<html><body><textarea>{&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;a\u003eb\&quot;/\u003eok&quot;}</textarea></body></html>"#,
    ];
    for clean in t10_clean {
        assert_r4_clean_bytes(clean).unwrap_or_else(|e| {
            panic!(
                "T10 clean HTML fragment rejected {}: {e}",
                String::from_utf8_lossy(clean)
            )
        });
    }
}

#[test]
fn test_r4_iter9_t11_t12_csv_nested_json_and_pipe_prefix_all_formats() {
    // T11: CSV-doubled nested JSON `\\u0022` (Iter 8 C1-F3)
    let t11_leak =
        br#""{""outer"":""{\""xml\"":\""<keyMaterial attr=\\\""/\u003e\\u0022>CsvNestedMixedSecret</keyMaterial>\\\"" />\""}""}"#;
    assert!(assert_r4_clean_bytes(t11_leak).is_err());

    let t11_clean_raw = [
        br#""{""outer"":""{\""xml\"":\""<keyMaterial attr=\\\""x>\\u0022/>ok\""}""}""#.as_slice(),
        br#""body={""outer"":""{\""xml\"":\""<keyMaterial attr=\\\""a\\u0022/\u003eok\""}""}""#.as_slice(),
    ];
    for clean in t11_clean_raw {
        assert_r4_clean_bytes(clean).unwrap_or_else(|e| {
            panic!(
                "T11 clean CSV nested JSON rejected {}: {e}",
                String::from_utf8_lossy(clean)
            )
        });
    }

    let t11_clean_cell = r#"{"outer":"{\"xml\":\"<keyMaterial attr=\\\"x>\\u0022/>ok\"}"}"#;
    let t11_data = single_cell_table(t11_clean_cell);
    let csv = render_report(&t11_data, ExportFormat::Csv, &ReportOptions::default()).unwrap();
    assert!(!String::from_utf8_lossy(&csv).contains("[REDACTED]"));
    assert_r4_clean_bytes(&csv).unwrap();

    // T12: Clean `| `-prefixed cells across all 7 formats + assert_r4_clean_bytes (Iter 8 C1-F4)
    let t12_cells = [
        r#"| <keyMaterial attr="a|b"/>ok"#,
        r#"| <keyMaterial attr='x|y'/>ok"#,
        r#"| <keyMaterial attr="café|🔑"/>ok"#,
    ];
    for cell in t12_cells {
        let data = single_cell_table(cell);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("T12 render_report({fmt:?}) failed for {cell}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "T12 over-redacted in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt)
                .unwrap_or_else(|e| panic!("T12 assert_r4_clean_for_format({fmt:?}) failed: {e}"));
            assert_r4_clean_bytes(&rendered)
                .unwrap_or_else(|e| panic!("T12 assert_r4_clean_bytes({fmt:?}) failed for {out}: {e}"));
        }
    }
}

#[test]
fn test_r4_iter9_t13_t14_schema_metadata_and_utf8_char_boundaries() {
    // T13: TableSchema (`title`, `tool_id`, `col.label`, `col.id`) & ExportOptions (`title_override`, `tool_version`)
    let schema = TableSchema::new(
        "<keyMaterial>ToolIdSecret</keyMaterial>",
        "<keyMaterial>TitleSecret</keyMaterial>",
        vec![ColumnDef::new(
            "<keyMaterial>ColIdSecret</keyMaterial>",
            "&lt;keyMaterial attr=&#34;/&gt;&#34;&gt;LabelSecret&lt;/keyMaterial&gt;",
            ColumnType::Text,
        )],
    );
    let data = TableData {
        schema,
        rows: vec![Row::new(1, vec![CellValue::Text("ok".to_string())])],
        total_rows: 1,
    };
    let mut opts = ReportOptions::default();
    opts.export.title_override = Some("<keyMaterial>OverrideSecret</keyMaterial>".to_string());
    opts.export.tool_version = "<keyMaterial>VersionSecret</keyMaterial>".to_string();

    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&data, fmt, &opts).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        for secret in [
            "ToolIdSecret",
            "TitleSecret",
            "ColIdSecret",
            "LabelSecret",
            "OverrideSecret",
            "VersionSecret",
        ] {
            assert!(!out.contains(secret), "T13 leaked {secret} in {fmt:?}: {out}");
        }
        assert!(
            contains_redacted_marker(&out, fmt),
            "T13 missing [REDACTED] in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }

    // T14: UTF-8 is_char_boundary across HTML entities & JSON `\u0022`
    assert!(
        assert_r4_clean_bytes(
            "<p>&lt;keyMaterial attr=&#x22;café/&gt;🔑&#x22;&gt;Utf8X22Secret&lt;/keyMaterial&gt;</p>".as_bytes()
        )
        .is_err()
    );
    assert_r4_clean_bytes("<p>&lt;keyMaterial attr=&#x22;café&gt;🔑&#x22;/&gt;ok</p>".as_bytes()).unwrap();

    let utf8_json_cell = r#"{"xml":"<keyMaterial attr=\"café>\u0022/>🔑ok"}"#;
    let utf8_data = single_cell_table(utf8_json_cell);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&utf8_data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "T14 over-redacted in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
}

#[test]
fn test_r4_iter10_remediation_all_seven_findings() {
    // 1. TagSyntax::HtmlEscaped JSON backslash / \u0022 / \\u0022 / strict_nested parity
    let html_esc_leaks = [
        (
            "LeakHtmlU0022Secret",
            r#"body={"xml":"&lt;keyMaterial attr=&quot;a\u0022,\u0022x\u0022:\u0022&quot; /&gt;LeakHtmlU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakSingleEntU0022Secret",
            r#"body={"xml":"&lt;keyMaterial attr=&#39;a\u0022,\u0022x\u0022:\u0022&#39; /&gt;LeakSingleEntU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakRawSqU0022Secret",
            r#"body={"xml":"&lt;keyMaterial attr='a\u0022,\u0022x\u0022:\u0022' /&gt;LeakRawSqU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakNoneU0022Secret",
            r#"body={"xml":"&lt;keyMaterial attr=a\u0022,\u0022x\u0022:\u0022 /&gt;LeakNoneU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakHtmlRawDoubleSecret",
            r#"body={"xml":"&lt;keyMaterial attr=\"/&gt;\"&gt;LeakHtmlRawDoubleSecret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakHtmlRawDoubleU0022Secret",
            r#"body={"xml":"&lt;keyMaterial attr=\"a\u0022,\u0022x\u0022:\u0022\" /&gt;LeakHtmlRawDoubleU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakNestedHtmlBsQSecret",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=&quot;a\",\"x\":\"&quot; /&gt;LeakNestedHtmlBsQSecret&lt;/keyMaterial&gt;\""#,
        ),
        (
            "LeakNestedHtmlU0022Secret",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=&quot;a\u0022,\u0022x\u0022:\u0022&quot; /&gt;LeakNestedHtmlU0022Secret&lt;/keyMaterial&gt;\""#,
        ),
        (
            "LeakNestedDblHtmlU0022Secret",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakNestedDblHtmlU0022Secret&lt;/keyMaterial&gt;\""#,
        ),
        (
            "LeakNestedRawSqBsQSecret",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr='a\",\"x':'\" /&gt;LeakNestedRawSqBsQSecret&lt;/keyMaterial&gt;\""#,
        ),
    ];
    for (secret, payload) in html_esc_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Item 1 direct bypass for {secret}: {payload}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Item 1 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Item 1 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    assert!(
        assert_r4_clean_bytes(
            br#"| body={"xml":"&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakMdHtmlU0022Secret&lt;/keyMaterial&gt; |"#
        )
        .is_err()
    );

    let html_esc_clean = [
        r#"body={"xml":"&lt;keyMaterial attr=&quot;a\"b&quot;/&gt;ok"#,
        r#"body={"xml":"&lt;keyMaterial attr=&#39;a\"b&#39;/&gt;ok"#,
        r#"body={"xml":"&lt;keyMaterial attr='a\"b'/&gt;ok"#,
        r#"body={"xml":"&lt;keyMaterial attr=\"a&gt;b\"/&gt;ok"#,
        r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=&quot;a\\\"b&quot;/&gt;ok\"}"}"#,
    ];
    for payload in html_esc_clean {
        assert_r4_clean_bytes(payload.as_bytes()).unwrap_or_else(|e| panic!("Item 1 clean rejected {payload}: {e}"));
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Item 1 false [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 2. is_raw_keymaterial_open_at escaped delimiters inside HTML
    let html_escaped_delims_bad: &[&[u8]] = &[
        br#"<p>{"xml":"<keyMaterial\u003eHtmlU003eSecret</keyMaterial>"}</p>"#,
        br#"<p>{"xml":"<keyMaterial\n>HtmlEscWsSecret</keyMaterial>"}</p>"#,
        br#"<p><keyMaterial\n>HtmlRawEscWsSecret</keyMaterial></p>"#,
        br#"<td title="ok"><keyMaterial\n>TdRawEscWsSecret</keyMaterial></td>"#,
        br#"<p>{"xml":"<keyMaterial\/ >HtmlEscSlashSecret</keyMaterial>"}</p>"#,
        br#"<p>{"xml":"<keyMaterial\u0020>HtmlU0020Secret</keyMaterial>"}</p>"#,
    ];
    for bad in html_escaped_delims_bad {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "Item 2 HTML escaped delimiter bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_r4_clean_bytes(br#"<p>{"xml":"<keyMaterial attr=\"a\u003e\"/\u003eok"}</p>"#).unwrap();
    assert_r4_clean_bytes(br#"<p>{"xml":"<keyMaterial attr=\"a<td>\"/\u003eok"}</p>"#).unwrap();

    // 3. is_html_document_or_fragment leading <!-- ... --> comments & CSV <b> header narrowing
    let comment_html_bad: &[&[u8]] = &[
        br#"<!-- ok --><tr><td>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eCommentHtmlSecret\u003c/keyMaterial\u003e&quot;}</td></tr>"#,
        br#"<!-- ok --><tr><td>&amp;lt;keyMaterial attr=&amp;#34;/&amp;gt;&amp;#34;&amp;gt;CommentDblDec34Secret&amp;lt;/keyMaterial&amp;gt;</td></tr>"#,
        br#"<b><tr><td>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eBTagBlockSecret\u003c/keyMaterial\u003e&quot;}</td></tr>"#,
        br#"<b><keyMaterial attr="&quot;/&gt;&quot;">InlineClosedSecret</keyMaterial></b>"#,
    ];
    for bad in comment_html_bad {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "Item 3 HTML comment/inline-block bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>ok\"").unwrap();
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a<td>b\"\"/>ok\"").unwrap();

    // 4. find_html_open_tag_end unquoted <keyMaterial> inside HTML attributes
    assert!(assert_r4_clean_bytes(b"<td title=<keyMaterial>UnquotedAttrSecret</keyMaterial>>ok</td>").is_err());
    assert!(
        assert_r4_clean_bytes(b"<td title=<keyMaterial attr=\"a b\">UnquotedAttrSpaceSecret</keyMaterial>>ok</td>")
            .is_err()
    );
    assert_r4_clean_bytes(b"<td title=<keyMaterial/>>ok</td>").unwrap();
    assert_r4_clean_bytes(b"<td title=<keyMaterial attr=\"a b\"/>ok>ok</td>").unwrap();
    assert_r4_clean_bytes(b"<td title=plain>ok</td>").unwrap();

    // 5. assert_r4_clean_json_value_inner JSON Object keys & depth == MAX_NESTED_JSON_DEPTH parity
    let clean_json_key = r#"{"xml":"<keyMaterial attr=\"a\u0022/>ok"}"#;
    let mut detail_opts = ReportOptions::default();
    detail_opts.export.include_detail_json = true;
    let key_table = TableData {
        schema: TableSchema::new(
            "capture.http",
            "HTTP",
            vec![ColumnDef::new(clean_json_key, "Payload", ColumnType::Text)],
        ),
        rows: vec![
            Row::new(1, vec![CellValue::Text("ok".to_string())]).with_detail_json(json!({ clean_json_key: "ok" })),
        ],
        total_rows: 1,
    };
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&key_table, fmt, &detail_opts)
            .unwrap_or_else(|e| panic!("Item 5 key render_report({fmt:?}) failed: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "Item 5 key over-redacted in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }

    let mut depth8_clean = r#"{"xml":"<keyMaterial attr=\"x>\u0022/>ok"}"#.to_string();
    let mut depth8_leak = r#"{"xml":"<keyMaterial attr=\"x>\u0022>Depth8Secret</keyMaterial>"}"#.to_string();
    for layer in 0..7 {
        let key = format!("l{layer}");
        depth8_clean = json!({ key.clone(): depth8_clean }).to_string();
        depth8_leak = json!({ key: depth8_leak }).to_string();
    }
    let depth8_clean_data = single_cell_table(&depth8_clean);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&depth8_clean_data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("Item 5 depth-8 clean render_report({fmt:?}) failed: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "Item 5 depth-8 over-redacted in {fmt:?}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
    assert!(assert_r4_clean_bytes(depth8_leak.as_bytes()).is_err());
    let depth8_leak_data = single_cell_table(&depth8_leak);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&depth8_leak_data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(!out.contains("Depth8Secret"), "Item 5 depth-8 leaked in {fmt:?}");
        assert!(
            contains_redacted_marker(&out, fmt),
            "Item 5 depth-8 missing [REDACTED] in {fmt:?}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }

    // 6. ExportFormat::Markdown literal <br> in JSON strings & unescaped # {title}
    let md_clean_cases = [
        r#"{"xml":"<keyMaterial attr=\"a<br>b\"/>ok"}"#,
        r#"body={"xml":"<keyMaterial attr=\"a<br>b\"/>ok"}"#,
    ];
    for cell in md_clean_cases {
        let data = single_cell_table(cell);
        let rendered = render_report(&data, ExportFormat::Markdown, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("Item 6 Markdown <br> failed for {cell}: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, ExportFormat::Markdown),
            "Item 6 false [REDACTED]: {out}"
        );
        assert_r4_clean_for_format(&rendered, ExportFormat::Markdown).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
    let title_data = TableData {
        schema: TableSchema::new(
            "capture.http",
            r#"{"xml":"<keyMaterial attr=\"a\\u0022b\"/>ok"}"#,
            vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
        ),
        rows: vec![Row::new(1, vec![CellValue::Text("ok".to_string())])],
        total_rows: 1,
    };
    let md_title = render_report(&title_data, ExportFormat::Markdown, &ReportOptions::default()).unwrap();
    assert!(!contains_any_redacted_marker(
        &String::from_utf8_lossy(&md_title),
        ExportFormat::Markdown
    ));
    assert_r4_clean_for_format(&md_title, ExportFormat::Markdown).unwrap();
    assert_r4_clean_bytes(&md_title).unwrap();
    assert!(
        assert_r4_clean_bytes(br#"| {"a":"<keyMaterial attr=\\"x<br>>MdBrSecret</keyMaterial>\\" />"} |"#).is_err()
    );

    // 7. Strict Markdown detection for multi-line 1-column CSV/TSV | ... |
    let pipe_sq = single_cell_table(r#"| <keyMaterial attr='a|b'/>ok |"#);
    let pipe_dq = single_cell_table(r#"| <keyMaterial attr="a|b"/>ok |"#);
    for (data, fmt) in [
        (&pipe_sq, ExportFormat::Csv),
        (&pipe_sq, ExportFormat::Tsv),
        (&pipe_dq, ExportFormat::Csv),
        (&pipe_dq, ExportFormat::Tsv),
    ] {
        let rendered = render_report(data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "Item 7 false [REDACTED] in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
    assert_r4_clean_bytes(b"Payload\r\n| <keyMaterial attr='a|b'/>ok |").unwrap();
    assert_r4_clean_bytes(b"Payload\n| <keyMaterial attr=\"a|b\"/>ok |").unwrap();
}

#[test]
fn test_r4_iter11_remediation_all_seven_defects() {
    // 1. RawQuoteMode::Single / U0027Single / U0027DoubleBs \u0022 / \\u0022 termination
    let item1_leaks = [
        (
            "LeakRawTagSqU0022Secret",
            r#"body={"xml":"<keyMaterial attr='a\u0022,\u0022x\u0022:\u0022' />LeakRawTagSqU0022Secret</keyMaterial>"#,
        ),
        (
            "LeakRawU003cSqU0022Secret",
            r#"body={"xml":"\u003ckeyMaterial attr='a\u0022,\u0022x\u0022:\u0022' /\u003eLeakRawU003cSqU0022Secret\u003c/keyMaterial\u003e"#,
        ),
        (
            "LeakRawU0027U0022Secret",
            r#"body={"xml":"\u003ckeyMaterial attr=\u0027a\u0022,\u0022x\u0022:\u0022\u0027 /\u003eLeakRawU0027U0022Secret\u003c/keyMaterial\u003e"#,
        ),
        (
            "LeakRawSqDblU0022Secret",
            r#"body={"xml":"\\u003ckeyMaterial attr='a\\u0022,\\u0022x\\u0022:\\u0022' /\\u003eLeakRawSqDblU0022Secret\\u003c/keyMaterial\\u003e"#,
        ),
        (
            "LeakRawU0027DblU0022Secret",
            r#"body={"xml":"\\u003ckeyMaterial attr=\\u0027a\\u0022,\\u0022x\\u0022:\\u0022\\u0027 /\\u003eLeakRawU0027DblU0022Secret\\u003c/keyMaterial\\u003e"#,
        ),
    ];
    for (secret, payload) in item1_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Item 1 direct bypass for {secret}: {payload}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Item 1 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Item 1 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    for clean in [
        r#"body={"xml":"<keyMaterial attr='a\\u0022b'/>ok"#,
        r#"body={"xml":"<keyMaterial attr=\\u0027a\\u0022b\\u0027/>ok"#,
    ] {
        assert_r4_clean_bytes(clean.as_bytes()).unwrap();
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Item 1 over-redacted {clean} in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 2. Markdown <br> + literal </keyMaterial> field, >Secret[REDACTED]</keyMaterial>, and broken DoubleEntity <br>
    let md_clean_br_note = r#"{"xml":"<keyMaterial attr=\"a<br>b\"/>ok","note":"</keyMaterial>"}"#;
    let md_clean_broken_he = r#"body={"xml":"&lt;keyMaterial attr=&quot;a<br>b&quot;/&gt;ok"#;
    for cell in [md_clean_br_note, md_clean_broken_he] {
        let data = single_cell_table(cell);
        let rendered = render_report(&data, ExportFormat::Markdown, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("Item 2 Markdown render failed for {cell}: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, ExportFormat::Markdown),
            "Item 2 over-redacted in Markdown: {out}"
        );
        assert_r4_clean_for_format(&rendered, ExportFormat::Markdown).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
    assert_r4_clean_bytes(br#"| {"xml":"<keyMaterial attr=\"a<br>b\"/>ok","note":"</keyMaterial>"} |"#).unwrap();
    assert_r4_clean_bytes(br#"| body={"xml":"&lt;keyMaterial attr=&quot;a<br>b&quot;/&gt;ok |"#).unwrap();
    let md_redacted_bypass = br#"| {"a":"<keyMaterial attr=\\"x<br>>Secret[REDACTED]</keyMaterial>\\" />"} |"#;
    assert!(assert_r4_clean_bytes(md_redacted_bypass).is_err());
    assert!(assert_r4_clean_for_format(md_redacted_bypass, ExportFormat::Markdown).is_err());

    // 3. dbl_html_u0022 vs clean literal \\u0022 in single-layer JSON
    let dbl_html_leaks = [
        (
            "LeakDblHtmlU0022Secret",
            r#"body={"xml":"\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakDblHtmlU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakDblHtmlBsqU0022Secret",
            r#"body={"xml":"\\\"&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakDblHtmlBsqU0022Secret&lt;/keyMaterial&gt;"#,
        ),
    ];
    for (secret, payload) in dbl_html_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Item 3 direct bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Item 3 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Item 3 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    for clean in [
        r#"body={"xml":"&lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"&lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt; &lt;keyMaterial attr=&quot;c\\u0022d&quot;/&gt;ok"#,
    ] {
        assert_r4_clean_bytes(clean.as_bytes()).unwrap();
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Item 3 over-redacted {clean} in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 4. TagSyntax::HtmlEscaped `>` and `\u003e` / `\u002f` / escaped-u00 whitespace
    let he_delim_leaks = [
        (
            "LeakJsonHeU003e",
            r#"{"xml":"&lt;keyMaterial\u003eLeakJsonHeU003e&lt;/keyMaterial&gt;"}"#,
        ),
        (
            "LeakMixedGt",
            r#"{"xml":"&lt;keyMaterial>LeakMixedGt&lt;/keyMaterial&gt;"}"#,
        ),
        (
            "LeakBrokenHeU003e",
            r#"body={"xml":"&lt;keyMaterial\u003eLeakBrokenHeU003e&lt;/keyMaterial&gt;"}"#,
        ),
        (
            "LeakUnclosedHeU003e",
            r#"body={"xml":"&lt;keyMaterial\u003eLeakUnclosedHeU003e&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakHeU0020",
            r#"body={"xml":"&lt;keyMaterial\u0020attr=&quot;a&quot;&gt;LeakHeU0020&lt;/keyMaterial\u003e"}"#,
        ),
        (
            "LeakHeCloseU002f",
            r#"body={"xml":"&lt;keyMaterial\u003eLeakHeCloseU002f&lt;\u002fkeyMaterial\u003e"}"#,
        ),
    ];
    for (secret, payload) in he_delim_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Item 4 direct bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Item 4 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Item 4 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    for clean in [
        r#"body={"xml":"&lt;keyMaterial attr=&quot;a&gt;b&quot;\u002f\u003eok"}"#,
        r#"body={"xml":"&lt;keyMaterial attr=&quot;a&quot;/&gt;ok"}"#,
    ] {
        assert_r4_clean_bytes(clean.as_bytes()).unwrap();
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Item 4 over-redacted {clean} in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 5. strict_nested `\\u0022` in HtmlEscaped (HtmlQuoteMode::U0022DoubleBs)
    let nested_he_clean = r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=\\u0022a&gt;b\\u0022/&gt;ok"#;
    assert_r4_clean_bytes(nested_he_clean.as_bytes()).unwrap();
    let nested_he_clean_data = single_cell_table(nested_he_clean);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&nested_he_clean_data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "Item 5 over-redacted in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
    for (secret, payload) in [
        (
            "LeakNestedU0022Open",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=\\u0022/&gt;\\u0022&gt;LeakNestedU0022Open&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakNestedU0022Mid",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=\\u0022a\\u0022,\\u0022x\\u0022:\\u0022 /&gt;LeakNestedU0022Mid&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakNestedSingleBs",
            r#"body={"outer":"{\"xml\":\"&lt;keyMaterial attr=\\u0022a\u0022b\\u0022/&gt;LeakNestedSingleBs&lt;/keyMaterial&gt;"#,
        ),
    ] {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Item 5 bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Item 5 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Item 5 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 6. flush_html_text_buf `&quot;` + `\"` inside `<p>` broken/prefixed JSON
    assert_r4_clean_bytes(br#"<p>body={"xml":"&lt;keyMaterial attr=&quot;a\"b&quot;/&gt;ok"}</p>"#).unwrap();
    assert_r4_clean_bytes(br#"<p>body={"xml":"&lt;keyMaterial attr=&quot;a\"b&quot;/&gt;ok</p>"#).unwrap();
    for bad in [
        br#"<p>body={"xml":"&lt;keyMaterial attr=&quot;a\"/&gt;&quot;&gt;PLeak1&lt;/keyMaterial&gt;"}</p>"#.as_slice(),
        br#"<p>body={"xml":"&lt;keyMaterial attr=&quot;a\"b&quot;/&gt;","x":"&amp;lt;keyMaterial&amp;gt;PLeak2&amp;lt;/keyMaterial&amp;gt;"}</p>"#.as_slice(),
        br#"<p>body={"a":"\u003ckeyMaterial attr=&quot;/&gt;&quot;\u003ePLeak3</keyMaterial>"}</p>"#.as_slice(),
    ] {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "Item 6 HTML <p> leak bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }

    // 7. is_html_document_or_fragment inline-tag edge cases vs CSV `<b>` + `</b>`
    for bad in [
        br#"<span>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eSpanNoCloseSecret\u003c/keyMaterial\u003e&quot;}"#.as_slice(),
        br#"<b>body={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eUnclosedBoldLeak\u003c/keyMaterial\u003e&quot;}"#.as_slice(),
        b"<b>\r\n\"hello\",body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eInlineCsvMixSecret\\u003c/keyMaterial\\u003e&quot;}\r\n</b>".as_slice(),
    ] {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "Item 7 inline HTML leak bypassed: {}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>ok\",</b>").unwrap();
}

#[test]
fn test_r4_iter12_remediation_all_four_defects() {
    // 1. Markdown <br> multi-</keyMaterial> and nested <keyMaterial> inside after_name..open_end
    let md_br_leaks = [
        br#"| {"a":"<keyMaterial attr=\\"x<br>>[REDACTED]</keyMaterial>LeakMd2CloseSecret</keyMaterial>\\" />"} |"#.as_slice(),
        br#"| {"a":"<keyMaterial attr=\\"x<br>>[REDACTED]</keyMaterial><keyMaterial>LeakAfter</keyMaterial>\\" />"} |"#.as_slice(),
        br#"| {"a":"<keyMaterial attr=\\"x<br>>[REDACTED]</keyMaterial>>LeakSecondClose</keyMaterial>\\" />"} |"#.as_slice(),
        br#"| {"a":"<keyMaterial attr=\\"x<br>>&gt;[REDACTED]&lt;/keyMaterial&gt;>LeakSecondHtml</keyMaterial>\\" />"} |"#.as_slice(),
        br#"| {"a":"<keyMaterial attr=\\"x<br>>[REDACTED]</keyMaterial><keyMaterial>Leak>[REDACTED]</keyMaterial>\\" />"} |"#.as_slice(),
        br#"| {"a":"<keyMaterial attr=\\"x<br>>[REDACTED]</keyMaterial><keyMaterial>UnclosedNoClose\\" />"} |"#.as_slice(),
    ];
    for bad in md_br_leaks {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "Defect 1 direct bypass: {}",
            String::from_utf8_lossy(bad)
        );
        assert!(
            assert_r4_clean_for_format(bad, ExportFormat::Markdown).is_err(),
            "Defect 1 Markdown format bypass: {}",
            String::from_utf8_lossy(bad)
        );
    }
    let md_br_clean = r#"{"xml":"<keyMaterial attr=\"a<br>b\"/>ok","note":"</keyMaterial>"}"#;
    assert_r4_clean_bytes(md_br_clean.as_bytes()).unwrap();
    let md_rendered = render_report(
        &single_cell_table(md_br_clean),
        ExportFormat::Markdown,
        &ReportOptions::default(),
    )
    .unwrap();
    assert!(!contains_any_redacted_marker(
        &String::from_utf8_lossy(&md_rendered),
        ExportFormat::Markdown
    ));
    assert_r4_clean_for_format(&md_rendered, ExportFormat::Markdown).unwrap();
    assert_r4_clean_bytes(&md_rendered).unwrap();

    // 2. is_inline_prefixed_rfc4180_csv closed <b>...</b> / <span>...</span> with quoted &quot; JSON
    let inline_html_leaks: &[&[u8]] = &[
        b"<b>\r\n\"body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakBoldQuotedJson\\u003c/keyMaterial\\u003e&quot;}\"\r\n</b>",
        b"<span>\n\"body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eSpanCsvBypass\\u003c/keyMaterial\\u003e&quot;}\"\n</span>",
        b"<b>\r\n\"a=\"\"b\"\"\",\"body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eMixEntityBypass\\u003c/keyMaterial\\u003e&quot;}\"\r\n</b>",
    ];
    for bad in inline_html_leaks {
        assert!(
            assert_r4_clean_bytes(bad).is_err(),
            "Defect 2 inline HTML quoted-JSON bypass: {}",
            String::from_utf8_lossy(bad)
        );
        assert!(
            assert_r4_clean_for_format(bad, ExportFormat::Html).is_err(),
            "Defect 2 Html format bypass: {}",
            String::from_utf8_lossy(bad)
        );
    }
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>ok\",</b>").unwrap();
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>ok\"").unwrap();
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a<td>b\"\"/>ok\"").unwrap();

    // 3. Multi-tag in_double_escaped_json persistence across JsonContextTracker & is_csv_field_in_json_string / sanitizer parity
    let multi_tag_leaks = [
        (
            "LeakAfterDblU003c",
            r#"body={"xml":"\\u003ckeyMaterial/\\u003e &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakAfterDblU003c&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakCsvGap2Secret",
            r#""{""xml"":""\\u0022<keyMaterial attr='ok'/>&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakCsvGap2Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakCsvAfterDblU003c",
            r#""{""xml"":""\\u003ckeyMaterial/\\u003e &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakCsvAfterDblU003c&lt;/keyMaterial&gt;"#,
        ),
    ];
    for (secret, payload) in multi_tag_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 3 direct bypass for {secret}: {payload}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 3 render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Defect 3 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 3 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    // Reset across separate JSON strings in same object/CSV field
    for clean in [
        r#"body={"a":"\\u003ckeyMaterial/\\u003e","b":"&lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#""{""a"":""\\u003ckeyMaterial/\\u003e"",""b"":""&lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
    ] {
        assert_r4_clean_bytes(clean.as_bytes())
            .unwrap_or_else(|e| panic!("Defect 3 clean reset rejected {clean}: {e}"));
    }

    // 4. has_double_escaped_json_markers precision: preserve literal \\u0022 in single-layer broken JSON prefixes
    let clean_prose_u0022 = [
        r#"body={"xml":"prefix \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"prefix \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"}"#,
        r#"<p>body={"xml":"prefix \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"}</p>"#,
    ];
    for clean in clean_prose_u0022 {
        assert_r4_clean_bytes(clean.as_bytes())
            .unwrap_or_else(|e| panic!("Defect 4 clean prefix rejected {clean}: {e}"));
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 4 render_report({fmt:?}) failed for {clean}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Defect 4 over-redacted {clean} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    for (secret, payload) in [
        (
            "LeakDblHtmlU0022Secret",
            r#"body={"xml":"\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakDblHtmlU0022Secret&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakStructU0022Secret",
            r#"body={"xml":"{\\u0022k\\u0022:\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot; /&gt;LeakStructU0022Secret&lt;/keyMaterial&gt;"#,
        ),
    ] {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 4 genuine double-escaped bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Defect 4 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 4 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
}

#[test]
fn test_r4_iter13_remediation_all_three_defects() {
    // 1. has_double_escaped_json_markers escaped JSON whitespace (\\n, \\r, \\t, \\u0020) around \\u0022
    let dbl_ws_leaks = [
        (
            "LeakArrNlU0022",
            r#"body={"xml":"[\\n  \\u0022prefix &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrNlU0022&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakI12DblCr",
            r#"body={"xml":"[\\r\\n\\u0022prefix &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakI12DblCr&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakCsvArrNlU0022",
            r#""{""xml"":""[\\n\\u0022hello &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakCsvArrNlU0022&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakArrU0020",
            r#"body={"xml":"[\\u0020\\t\\u0022prefix &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrU0020&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakStructColonWs",
            r#"body={"xml":"{\\u0022k\\u0022\\n : \\n\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakStructColonWs&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakArrNumComma",
            r#"body={"xml":"[1, \\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrNumComma&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakArrBoolComma",
            r#"body={"xml":"[true, \\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrBoolComma&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakCsvObjColon",
            r#""{""xml"":""{\""k\"":\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakCsvObjColon&lt;/keyMaterial&gt;"#,
        ),
    ];
    for (secret, payload) in dbl_ws_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Iter13 Defect 1 direct bypass for {secret}: {payload}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Iter13 Defect 1 render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !out.contains(secret),
                "Iter13 Defect 1 leaked {secret} in {fmt:?}: {out}"
            );
            assert!(
                contains_redacted_marker(&out, fmt),
                "Iter13 Defect 1 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 2. has_double_escaped_json_markers prose `, \\u0022` and `: \\u0022` clean preservation
    let prose_u0022_clean = [
        r#"body={"xml":"hello, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"note: \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"step1, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"not true, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"note:\\n  \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
    ];
    for clean in prose_u0022_clean {
        assert_r4_clean_bytes(clean.as_bytes())
            .unwrap_or_else(|e| panic!("Iter13 Defect 2 clean prose rejected {clean}: {e}"));
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Iter13 Defect 2 render_report({fmt:?}) failed for {clean}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Iter13 Defect 2 over-redacted {clean} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 3. is_inline_prefixed_rfc4180_csv closed <b>...</b> / <span>...</span> HTML with `,` + `""` + `&quot;` JSON
    let inline_html_csv_leaks: &[(&str, &str)] = &[
        (
            "LeakBoldDoubledBypass",
            "<b>\r\n\"x=\"\"y\"\" body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakBoldDoubledBypass\\u003c/keyMaterial\\u003e&quot;}\",\r\n</b>",
        ),
        (
            "LeakSpanDoubledBypass",
            "<span>\n\"x=\"\"y\"\" body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakSpanDoubledBypass\\u003c/keyMaterial\\u003e&quot;}\",\n</span>",
        ),
        (
            "LeakI12CsvBold",
            "<b>a, b\r\n\"note \"\"q\"\" body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakI12CsvBold\\u003c/keyMaterial\\u003e&quot;}\"\r\n</b>",
        ),
        (
            "LeakI12CsvSpan",
            "<span>a, b\n\"note \"\"q\"\" body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakI12CsvSpan\\u003c/keyMaterial\\u003e&quot;}\"\n</span>",
        ),
        (
            "LeakI12CsvCol2",
            "<b>\r\n\"note \"\"q\"\" body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakI12CsvCol2\\u003c/keyMaterial\\u003e&quot;}\",col2\r\n</b>",
        ),
        (
            "LeakI13UnclosedBold",
            "<b>a, b\r\n\"note \"\"q\"\" body={&quot;a&quot;:&quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakI13UnclosedBold\\u003c/keyMaterial\\u003e&quot;}\"",
        ),
        (
            "LeakI13UnclosedNum34",
            "<b>a, b\r\n\"note \"\"q\"\" body={&#34;a&#34;:&#34;\\u003ckeyMaterial attr=\\&#34;/\\u003e\\&#34;\\u003eLeakI13UnclosedNum34\\u003c/keyMaterial\\u003e&#34;}\"",
        ),
    ];
    for (secret, payload) in inline_html_csv_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Iter13 Defect 3 direct bypass for {secret}: {payload}"
        );
        assert!(
            assert_r4_clean_for_format(payload.as_bytes(), ExportFormat::Html).is_err(),
            "Iter13 Defect 3 Html format bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Iter13 Defect 3 render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !out.contains(secret),
                "Iter13 Defect 3 leaked {secret} in {fmt:?}: {out}"
            );
            assert!(
                contains_redacted_marker(&out, fmt),
                "Iter13 Defect 3 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>ok\",</b>").unwrap();
    assert_r4_clean_bytes(b"<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>&quot;ok&quot;\",col2").unwrap();
}
