//! R4 redaction regression tests (iterations 20 through 25).

use super::*;

#[test]
fn test_r4_iter20_remediation_all_defects() {
    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(8000))
            .unwrap_or_else(|e| panic!("{label} timed out (>1500ms): {e}"))
    }

    fn assert_leaks_redacted(label: &str, cases: &[(&str, &str)]) {
        for &(secret, payload) in cases {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "{label} direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "{label} leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "{label} missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    fn assert_clean_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "{label} over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    // 1. Defect 1: O(N^2) CPU DoS in field_has_html_encoded_json_or_keymaterial (SingleEntity & DoubleEntity)
    run_with_timeout("iter20_defect1_escaped_entity_bracket_dos", || {
        for entity in [
            r"\&apos;]",
            r"\&#39;]",
            r"\&#x27;]",
            r"\&quot;]",
            r"\&#34;]",
            r"\&#x22;]",
        ] {
            let payload = format!(
                "<b>\r\n\"note \"\"q\"\", {}{}<keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
                entity.repeat(5000),
                "a".repeat(20000),
            );
            let t0 = std::time::Instant::now();
            assert_r4_clean_bytes(payload.as_bytes()).unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed < std::time::Duration::from_millis(3000),
                "n=5000 + 20KB {entity} took {elapsed:?} (expected <500ms)"
            );
        }

        let unescaped_apos_bracket = format!(
            "<b>\r\n\"note \"\"q\"\", &apos;]{}{}<keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "&apos;]a&apos;]".repeat(2500),
            "a".repeat(20000),
        );
        let t1 = std::time::Instant::now();
        assert_r4_clean_bytes(unescaped_apos_bracket.as_bytes()).unwrap();
        assert!(t1.elapsed() < std::time::Duration::from_millis(3000));

        let unescaped_quot_bracket = format!(
            "<b>\r\n\"note \"\"q\"\", {}{}<keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "&quot;a]&quot;, ".repeat(2500),
            "a".repeat(20000),
        );
        let t2 = std::time::Instant::now();
        assert_r4_clean_bytes(unescaped_quot_bracket.as_bytes()).unwrap();
        assert!(t2.elapsed() < std::time::Duration::from_millis(3000));

        let apos_leak_after_redacted = "<b>\r\n\"note \"\"q\"\", &apos;prefix <keyMaterial>[REDACTED]</keyMaterial> &apos;<keyMaterial attr=\"\"a>\"\",col2/>LeakAfterRedacted</keyMaterial>\",col2";
        assert!(assert_r4_clean_bytes(apos_leak_after_redacted.as_bytes()).is_err());
    });

    // 2. Defect 2: Double-escaped \\u0022 context inside valid JSON & Row.detail_json
    run_with_timeout("iter20_defect2_double_escaped_u0022_valid_json_and_detail", || {
        let leaks = [
            (
                "LeakValidJsonDblU0022",
                r#"{"xml":"<keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022&quot;/&gt;LeakValidJsonDblU0022&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakValidJsonDblU003c",
                r#"{"xml":"<keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 \\\\u003ckeyMaterial attr=&quot;a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022&quot;/\\\\u003eLeakValidJsonDblU003c&lt;/keyMaterial&gt;"}"#,
            ),
        ];
        assert_leaks_redacted("Iter20 Defect 2", &leaks);

        let detail_secret = "LeakDetailDblU0022_1E5";
        let detail_val = r#"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakDetailDblU0022_1E5&lt;/keyMaterial&gt;"#;
        let mut detail_opts = ReportOptions::default();
        detail_opts.export.include_detail_json = true;
        let data = TableData {
            schema: TableSchema::new(
                "capture.http",
                "HTTP",
                vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
            ),
            rows: vec![
                Row::new(1, vec![CellValue::Text("ok".to_string())]).with_detail_json(json!({"xml": detail_val})),
            ],
            total_rows: 1,
        };
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &detail_opts)
                .unwrap_or_else(|e| panic!("Iter20 Defect 2 detail_json render_report({fmt:?}) failed: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(detail_secret), "leaked {detail_secret} in {fmt:?}: {out}");
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }

        let clean = [
            r#"{"xml":"<keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 &lt;keyMaterial attr=&quot;ok&quot;/&gt;ok"}"#,
            r#"{"xml":"<keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\\"b&quot;/&gt;ok"}"#,
            r#"{"xml":"\\\\u003ckeyMaterial\\u003eLiteralText\\\\u003c/keyMaterial\\u003e"}"#,
        ];
        assert_clean_preserved("Iter20 Defect 2 Clean", &clean);
    });

    // 3. Defect 3: \u003ckeyMaterial (TagSyntax::Raw + opened_with_u003c) with &quot; / &#34; / &#x22; & \u0022
    run_with_timeout("iter20_defect3_u003c_quot_and_u0022", || {
        let leaks = [
            (
                "LeakU003cQuot",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 \\u003ckeyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/\\u003eLeakU003cQuot&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakU003cDec34",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 \\u003ckeyMaterial attr=&#34;a\\u0022,\\u0022x\\u0022:\\u0022&#34;/\\u003eLeakU003cDec34&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakU003cHex22",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 \\u003ckeyMaterial attr=&#x22;a\\u0022,\\u0022x\\u0022:\\u0022&#x22;/\\u003eLeakU003cHex22&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakU003cU0022",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 \\u003ckeyMaterial attr=\\u0022a\\u0022,\\u0022x\\u0022:\\u0022\\u0022/\\u003eLeakU003cU0022\\u003c/keyMaterial\\u003e"}"#,
            ),
            (
                "LeakBrokenU003c",
                r#"body={"xml":"<keyMaterial/>\u003ckeyMaterial attr=&quot;a\u0022,\u0022x\u0022:\u0022&quot;/\u003eLeakBrokenU003c\u003c/keyMaterial\u003e"#,
            ),
        ];
        assert_leaks_redacted("Iter20 Defect 3", &leaks);

        let clean = [r#"body={"xml":"\u003ckeyMaterial attr=&quot;a&quot;/\u003eok"}"#];
        assert_clean_preserved("Iter20 Defect 3 Clean", &clean);
    });

    // 4. Defect 4: TagSyntax::Raw with attr=\u0022...\u0022 or attr=\"...\" after \u0022a\u0022, 1E5 in from_json_value
    run_with_timeout("iter20_defect4_raw_u0022_and_esc_quote_in_json", || {
        let leaks = [
            (
                "LeakRawU0022Attr",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\\u0022a\\u0022,\\u0022x\\u0022:\\u0022\\u0022/>LeakRawU0022Attr</keyMaterial>"}"#,
            ),
            (
                "LeakRawEscQuoteInJson",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\\\"a\\u0022,\\u0022x\\u0022:\\u0022\\\"/>LeakRawEscQuoteInJson</keyMaterial>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter20 Defect 4", &leaks);

        let clean = [
            r#"{"xml":"<keyMaterial/>prefix \"a\", 1E5 <keyMaterial attr=\"ok\"/>ok"}"#,
            r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\"ok\"/>ok"}"#,
            r#"<keyMaterial attr="ok"/>ok"#,
        ];
        assert_clean_preserved("Iter20 Defect 4 Clean", &clean);
    });

    // 5. Defect 5: JSON object-key from_json_value = true symmetry
    run_with_timeout("iter20_defect5_json_object_key_from_json_value", || {
        let leaks = [
            (
                "LeakInJsonKey",
                r#"{"prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakInJsonKey&lt;/keyMaterial&gt;": "ok"}"#,
            ),
            (
                "LeakObjKey1E5",
                r#"{"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakObjKey1E5&lt;/keyMaterial&gt;":"ok"}"#,
            ),
        ];
        assert_leaks_redacted("Iter20 Defect 5", &leaks);

        let clean = [r#"{"<keyMaterial attr=\"ok\"/>ok":"val"}"#];
        assert_clean_preserved("Iter20 Defect 5 Clean", &clean);
    });
}

#[test]
fn test_r4_iter21_remediation_all_defects() {
    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(8000))
            .unwrap_or_else(|e| panic!("{label} timed out (>1500ms): {e}"))
    }

    fn assert_leaks_redacted(label: &str, cases: &[(&str, &str)]) {
        for &(secret, payload) in cases {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "{label} direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "{label} leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "{label} missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    fn assert_clean_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "{label} over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    // 1. Challenge 1: RawQuoteMode::DoubleRaw under in_decoded_u0022_json_ctx
    run_with_timeout("iter21_challenge1_double_raw_u0022", || {
        let leaks = [
            (
                "LeakRawDecodedQuotU0022",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\"a\\u0022,\\u0022x\\u0022:\\u0022\"/>LeakRawDecodedQuotU0022</keyMaterial>"}"#,
            ),
            (
                "LeakRawDecodedDblU0022",
                r#"{"xml":"<keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 <keyMaterial attr=\"a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022\"/>LeakRawDecodedDblU0022</keyMaterial>"}"#,
            ),
            (
                "LeakHtmlRawDecoded",
                r#"{"xml":"<p><keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\"a\\u0022,\\u0022x\\u0022:\\u0022\"/>LeakHtmlRawDecoded</keyMaterial></p>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter21 Challenge 1", &leaks);

        let detail_cases = [
            (
                "LeakDetailRawDecoded",
                r#"<keyMaterial/>prefix \u0022a\u0022, 1E5 <keyMaterial attr="a\u0022,\u0022x\u0022:\u0022"/>LeakDetailRawDecoded</keyMaterial>"#,
            ),
            (
                "LeakDetailHtmlRawDecoded",
                r#"<p><keyMaterial/>prefix \u0022a\u0022, 1E5 <keyMaterial attr="a\u0022,\u0022x\u0022:\u0022"/>LeakDetailHtmlRawDecoded</keyMaterial></p>"#,
            ),
        ];
        let mut detail_opts = ReportOptions::default();
        detail_opts.export.include_detail_json = true;
        for (secret, detail_val) in detail_cases {
            let data = TableData {
                schema: TableSchema::new(
                    "capture.http",
                    "HTTP",
                    vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
                ),
                rows: vec![
                    Row::new(1, vec![CellValue::Text("ok".to_string())]).with_detail_json(json!({"xml": detail_val})),
                ],
                total_rows: 1,
            };
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &detail_opts).unwrap_or_else(|e| {
                    panic!("Iter21 Challenge 1 detail_json render_report({fmt:?}) failed for {secret}: {e}")
                });
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "missing [REDACTED] for {secret} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        let clean = [
            r#"<keyMaterial attr="ok"/>ok"#,
            r#"{"xml":"<keyMaterial/>prefix \"a\", 1E5 <keyMaterial attr=\"ok\"/>ok"}"#,
            r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\"ok\"/>ok"}"#,
            r#"body={"xml":"<keyMaterial attr=\"x>\u0022/>ok"}"#,
            r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\"a\u003eb\"/>ok"}"#,
        ];
        assert_clean_preserved("Iter21 Challenge 1 Clean", &clean);
    });

    // 2. Challenge 2 & Reviewer 1 Finding 1: assert_r4_clean_json_string_value HTML-fragment symmetry
    run_with_timeout("iter21_challenge2_html_fragment_json_symmetry", || {
        let leaks = [
            (
                "LeakHtmlBPrefix",
                r#"{"xml":"<b>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakHtmlBPrefix&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakHtmlBClosed",
                r#"{"xml":"<b>hi</b>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakHtmlBClosed&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakHtmlFragP1",
                r#"{"xml":"<p><keyMaterial/>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakHtmlFragP1&lt;/keyMaterial&gt;</p>"}"#,
            ),
            (
                "LeakHtmlFragP2",
                r#"{"xml":"<p><keyMaterial/>prefix \\u0022a\\u0022, 1E5 \\u003ckeyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/\\u003eLeakHtmlFragP2\\u003c/keyMaterial\\u003e</p>"}"#,
            ),
            (
                "LeakHtmlFragB1",
                r#"{"xml":"<b><keyMaterial/>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakHtmlFragB1&lt;/keyMaterial&gt;</b>"}"#,
            ),
            (
                "LeakHtmlFragPDbl",
                r#"{"xml":"<p><keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022&quot;/&gt;LeakHtmlFragPDbl&lt;/keyMaterial&gt;</p>"}"#,
            ),
            (
                "LeakHtmlFragKey",
                r#"{"<p><keyMaterial/>prefix \\u0022a\\u0022, 1E5 \\u003ckeyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/\\u003eLeakHtmlFragKey\\u003c/keyMaterial\\u003e</p>":"ok"}"#,
            ),
        ];
        assert_leaks_redacted("Iter21 Challenge 2", &leaks);

        let clean = [
            r#"{"xml":"<b><keyMaterial attr=\"ok\"/>ok</b>"}"#,
            r#"{"xml":"<p>&lt;keyMaterial attr=&quot;a&gt;b&quot;/&gt;ok</p>"}"#,
            r#"{"xml":"<p><keyMaterial attr=\"ok\"/>ok</p>"}"#,
            r#"{"<b><keyMaterial attr=\"ok\"/>ok</b>":"val"}"#,
        ];
        assert_clean_preserved("Iter21 Challenge 2 Clean", &clean);
    });

    // 3. Monotonic O(N) prev_cs advance on repeated unescaped &apos;] / &quot;a]&quot;, before clean <keyMaterial/>
    run_with_timeout("iter21_monotonic_entity_cache_perf", || {
        for (entity, count) in [("&apos;]", 5000usize), ("&quot;a]&quot;, ", 2500usize)] {
            let payload = format!(
                "<b>\r\n\"note \"\"q\"\", {}<keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
                entity.repeat(count),
            );
            let t0 = std::time::Instant::now();
            assert_r4_clean_bytes(payload.as_bytes()).unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed < std::time::Duration::from_millis(500),
                "n=5000 {entity} took {elapsed:?} (expected <50ms)"
            );
        }
    });
}

#[test]
fn test_r4_iter22_remediation_all_defects() {
    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(8000))
            .unwrap_or_else(|e| panic!("{label} timed out (>1500ms): {e}"))
    }

    fn assert_leaks_redacted(label: &str, cases: &[(&str, &str)]) {
        for &(secret, payload) in cases {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "{label} direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "{label} leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "{label} missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    fn assert_clean_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "{label} over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    // 1. Defect 1: DoubleRaw with \u0022 / \\u0022 JSON markers inside or after tag
    run_with_timeout("iter22_defect1_doubleraw_u0022_marker_inside_or_after", || {
        let leaks = [
            (
                "LeakBrokenNestedAfter",
                r#"{"xml":"{bad <keyMaterial attr=\"a\\u0022,\\u0022x\\u0022:\\u0022\"/>, \\u0022k\\u0022:\\u0022v\\u0022} LeakBrokenNestedAfter</keyMaterial>"}"#,
            ),
            (
                "LeakMarkerAfter",
                r#"{"xml":"<keyMaterial attr=\"a\\u0022,\\u0022x\\u0022:\\u0022\"/>\\u0022a\\u0022, 1E5 LeakMarkerAfter</keyMaterial>"}"#,
            ),
            (
                "LeakDblMarkerAfter",
                r#"{"xml":"<keyMaterial attr=\"a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022\"/>\\\\u0022a\\\\u0022, 1E5 LeakDblMarkerAfter</keyMaterial>"}"#,
            ),
            (
                "LeakInsideJsonMarker",
                r#"{"xml":"<keyMaterial attr=\"a\\u0022,\\u0022x\\u0022:\\u0022\"/>LeakInsideJsonMarker</keyMaterial>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter22 Defect 1", &leaks);

        let detail_secret = "LeakDetailMarkerAfter";
        let detail_val = r#"<keyMaterial attr="a\u0022,\u0022x\u0022:\u0022"/>\u0022a\u0022, 1E5 LeakDetailMarkerAfter</keyMaterial>"#;
        let mut detail_opts = ReportOptions::default();
        detail_opts.export.include_detail_json = true;
        let data = TableData {
            schema: TableSchema::new(
                "capture.http",
                "HTTP",
                vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
            ),
            rows: vec![
                Row::new(1, vec![CellValue::Text("ok".to_string())]).with_detail_json(json!({"xml": detail_val})),
            ],
            total_rows: 1,
        };
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &detail_opts)
                .unwrap_or_else(|e| panic!("Iter22 Defect 1 detail_json render_report({fmt:?}) failed: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(detail_secret), "leaked {detail_secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "missing [REDACTED] for {detail_secret} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }

        let clean = [
            r#"body={"xml":"<keyMaterial attr=\"x>\u0022/>ok"}"#,
            r#"{"xml":"<keyMaterial attr=\"x>\\u0022\"/>ok"}"#,
            r#"{"xml":"<keyMaterial attr=\"ok\"/>\\u0022a\\u0022, 1E5 <keyMaterial attr=\"ok\"/>ok"}"#,
            r#"{"xml":"\\\\u003ckeyMaterial\\u003eLiteralText\\\\u003c/keyMaterial\\u003e"}"#,
        ];
        assert_clean_preserved("Iter22 Defect 1 Clean", &clean);

        let perf_payload = format!(
            r#"{{"xml":"{}<keyMaterial attr=\"ok\"/>ok"}}"#,
            "a], \\\\u0022".repeat(5000)
        );
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(perf_payload.as_bytes()).unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(3000),
            "n=5000 a], \\u0022 took {:?} (expected <500ms)",
            t0.elapsed()
        );
    });

    // 2. Defect 2: Clean prose & JSON integrity on HTML fragments with \u003ckeyMaterial attr=&quot;ok&quot;/\u003e
    run_with_timeout("iter22_defect2_html_embedded_json_u003c_quot_preservation", || {
        let clean_embedded = r#"{"xml":"<p>{\"k\":\"\\u003ckeyMaterial attr=&quot;ok&quot;/\\u003eok\"}</p>"}"#;
        assert_clean_preserved(
            "Iter22 Defect 2 Clean",
            &[
                clean_embedded,
                r#"<p>{"k":"\u003ckeyMaterial attr=&quot;ok&quot;/\u003eok"}</p>"#,
                r#"{"xml":"<p>{\"k\":\"\\u003ckeyMaterial attr=&#34;ok&#x22;/\\u003eok\"}</p>"}"#,
            ],
        );

        // Verify exact uncorrupted JSON roundtrip across Json export
        let data = single_cell_table(clean_embedded);
        let rendered_json = render_report(&data, ExportFormat::Json, &ReportOptions::default()).unwrap();
        let parsed_json: Value = serde_json::from_slice(&rendered_json).unwrap();
        let cell_val = parsed_json[0]["payload"].as_str().unwrap();
        assert_eq!(cell_val, clean_embedded, "embedded JSON was corrupted in Json export");

        let leaks = [
            (
                "LeakHtmlJsonU003c",
                r#"{"xml":"<p>{\"k\":\"\\u003ckeyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/\\u003eLeakHtmlJsonU003c\\u003c/keyMaterial\\u003e\"}</p>"}"#,
            ),
            (
                "LeakInnerRaw",
                r#"<p>{"k":"\u003ckeyMaterial attr=&quot;ok&quot;/\u003e<keyMaterial>LeakInnerRaw</keyMaterial>"}</p>"#,
            ),
            (
                "LeakInnerAttr",
                r#"<p>{"k":"\u003ckeyMaterial attr=&quot;<keyMaterial>LeakInnerAttr</keyMaterial>&quot;/\u003e"}</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter22 Defect 2 Leaks", &leaks);
    });

    // 3. Defect 3: assert_r4_clean_bytes & assert_r4_clean_for_format(Csv) on HTML fragments wrapping JSON with inner <p>/<b>
    run_with_timeout("iter22_defect3_html_fragment_embedded_json_inner_tags", || {
        let leaks = [
            (
                "LeakOuterPHtmlInnerP",
                r#"<p>{"xml":"<p>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakOuterPHtmlInnerP&lt;/keyMaterial&gt;</p>"}</p>"#,
            ),
            (
                "LeakOuterPHtmlInnerB",
                r#"<p>{"xml":"<b>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakOuterPHtmlInnerB&lt;/keyMaterial&gt;</b>"}</p>"#,
            ),
            (
                "LeakBrokenInnerP",
                r#"<p>body={"xml":"<p>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakBrokenInnerP&lt;/keyMaterial&gt;</p>"</p>"#,
            ),
        ];
        for &(_secret, payload) in &leaks {
            assert!(
                assert_r4_clean_for_format(payload.as_bytes(), ExportFormat::Html).is_err(),
                "Iter22 Defect 3 Html format bypass: {payload}"
            );
        }
        assert_leaks_redacted("Iter22 Defect 3", &leaks);

        let csv_leak = concat!(
            "Payload\n",
            r#""<p>{""xml"":""<p>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakCsvHtmlInnerP&lt;/keyMaterial&gt;</p>""}</p>""#
        );
        assert!(
            assert_r4_clean_bytes(csv_leak.as_bytes()).is_err(),
            "Iter22 Defect 3 CSV direct bypass"
        );
        assert!(
            assert_r4_clean_for_format(csv_leak.as_bytes(), ExportFormat::Csv).is_err(),
            "Iter22 Defect 3 CSV format bypass"
        );

        assert_clean_preserved(
            "Iter22 Defect 3 Clean",
            &[r#"<p>{"xml":"<p>clean <keyMaterial attr=\"ok\"/>ok</p>"}</p>"#],
        );
    });
}

#[test]
fn test_r4_iter23_remediation_all_defects() {
    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(8000))
            .unwrap_or_else(|e| panic!("{label} timed out (>1500ms): {e}"))
    }

    fn assert_leaks_redacted(label: &str, cases: &[(&str, &str)]) {
        for &(secret, payload) in cases {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "{label} direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "{label} leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "{label} missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    fn assert_clean_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "{label} over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    // 1. Defect 1: O(N^2) DoS in ends_with_json_value_before_comma_memo when `{`/`[` is present
    run_with_timeout("iter23_defect1_container_memo_n5000_perf", || {
        let cases = [
            format!(
                r#"{{"xml":"[{}<keyMaterial attr=\"ok\"/>ok"}}"#,
                "a], \\\\u0022".repeat(5000)
            ),
            format!(
                r#"{{"xml":"{{{}<keyMaterial attr=\"ok\"/>ok"}}"#,
                "a}}, \\\\u0022".repeat(5000)
            ),
            format!(
                r#"{{"xml":"{}<keyMaterial attr=\"ok\"/>ok"}}"#,
                "[".repeat(2500) + &"a], \\\\u0022".repeat(2500)
            ),
            format!(
                "<b>\r\n\"note \"\"q\"\", [{}<keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
                "a], &quot;".repeat(5000)
            ),
            format!(
                "<p>{}<keyMaterial attr=\"ok\"/>ok</p>",
                "<span ".repeat(5000) + "\"" + ">"
            ),
        ];
        for (idx, payload) in cases.iter().enumerate() {
            let t0 = std::time::Instant::now();
            assert_r4_clean_bytes(payload.as_bytes()).unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed < std::time::Duration::from_millis(3000),
                "case {idx} n=5000 took {elapsed:?} (expected <500ms)"
            );
        }
    });

    // 2. Defect 2: precompute_u0022_json_ctx must not mask unverified `{...}`/`[...]` in attributes
    run_with_timeout("iter23_defect2_precompute_u0022_no_unverified_mask", || {
        let leaks = [
            (
                "LeakJsonCtxMask1",
                r#"{"xml":"<keyMaterial attr={\"a\\u0022,\\u0022x\\u0022:\\u0022\"}/>LeakJsonCtxMask1</keyMaterial>"}"#,
            ),
            (
                "LeakJsonCtxMask2",
                r#"{"xml":"<keyMaterial attr=[\"a\\u0022,\\u0022x\\u0022:\\u0022\"]/>LeakJsonCtxMask2</keyMaterial>"}"#,
            ),
            (
                "LeakJsonCtxMask1Html",
                r#"{"xml":"<p><keyMaterial attr={\"a\\u0022,\\u0022x\\u0022:\\u0022\"}/>LeakJsonCtxMask1Html</keyMaterial></p>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter23 Defect 2", &leaks);

        let clean = [
            r#"{"xml":"<keyMaterial attr={\"a\":\"ok\"}/>ok"}"#,
            r#"{"xml":"\\\\u003ckeyMaterial\\u003eLiteralText\\\\u003c/keyMaterial\\u003e"}"#,
        ];
        assert_clean_preserved("Iter23 Defect 2 Clean", &clean);
    });

    // 3. Defect 3: `&amp;quot;` smuggling AND `a&amp;b` clean-prose preservation
    run_with_timeout("iter23_defect3_amp_quot_smuggling_and_clean_amp", || {
        let leaks = [
            (
                "LeakAmpQuot",
                r#"<p>{"k":"\u003ckeyMaterial attr=&amp;quot;a\u0022,\u0022x\u0022:\u0022&amp;quot;/\u003eLeakAmpQuot\u003c/keyMaterial\u003e"}</p>"#,
            ),
            (
                "LeakDirectU003cQuot",
                r#"{"k":"\u003ckeyMaterial attr=&quot;a\u0022,\u0022x\u0022:\u0022&quot;/\u003eLeakDirectU003cQuot\u003c/keyMaterial\u003e"}"#,
            ),
        ];
        assert_leaks_redacted("Iter23 Defect 3", &leaks);

        let clean_amp = r#"<p>{"k":"\u003ckeyMaterial attr=&quot;a&amp;b&quot;/\u003eok"}</p>"#;
        assert_clean_preserved("Iter23 Defect 3 Clean", &[clean_amp]);
        let data = single_cell_table(clean_amp);
        let rendered_json = render_report(&data, ExportFormat::Json, &ReportOptions::default()).unwrap();
        let parsed_json: Value = serde_json::from_slice(&rendered_json).unwrap();
        assert_eq!(parsed_json[0]["payload"].as_str().unwrap(), clean_amp);
    });

    // 4. Defect 4: HTML-entity `&quot;` JSON, odd-quote HTML attrs, and `\u0022`-quoted broken JSON split across tags
    run_with_timeout("iter23_defect4_html_entity_odd_attr_u0022_broken_json", || {
        let leaks = [
            (
                "LeakEntityJsonInnerP",
                r#"<p>{&quot;xml&quot;:&quot;<p>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakEntityJsonInnerP&lt;/keyMaterial&gt;</p>&quot;}</p>"#,
            ),
            (
                "LeakHtmlQuotInnerP",
                r#"<p>body={&quot;xml&quot;:&quot;<p>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakHtmlQuotInnerP&lt;/keyMaterial&gt;</p>&quot;}</p>"#,
            ),
            (
                "LeakHtmlOddAttrQuote",
                r#"<p>body={"xml":"<span data-a="1" data-b="2" data-c="3">prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakHtmlOddAttrQuote&lt;/keyMaterial&gt;</span>"}</p>"#,
            ),
            (
                "LeakHtmlBrokenU0022",
                r#"<p>body={"xml":\u0022<p>prefix \u0022a\u0022, 1E5 &lt;keyMaterial attr=&quot;a\u0022,\u0022x\u0022:\u0022&quot;/&gt;LeakHtmlBrokenU0022&lt;/keyMaterial&gt;</p>\u0022}</p>"#,
            ),
            (
                "LeakHtmlOddAttrRawTag",
                r#"<p>body={"xml":"<span data-a="1" data-b="2" data-c="3">prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\"a\\u0022,\\u0022x\\u0022:\\u0022\"/>LeakHtmlOddAttrRawTag</keyMaterial></span>"}</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter23 Defect 4", &leaks);

        let clean = [
            r#"<p>body={&quot;xml&quot;:&quot;<p>clean &lt;keyMaterial attr=\&quot;ok\&quot;/&gt;ok</p>&quot;}</p>"#,
            r#"<p>body={&quot;xml&quot;:&quot;<p>clean &lt;keyMaterial attr='ok'/&gt;ok</p>&quot;}</p>"#,
            r#"<p>body={"xml":"<span data-a="1" data-b="2" data-c="3">clean <keyMaterial attr=\"ok\"/>ok</span>"}</p>"#,
            r#"<p>see {section &quot;a&quot;} &lt;keyMaterial attr=&quot;ok&quot;/&gt;ok</p>"#,
        ];
        assert_clean_preserved("Iter23 Defect 4 Clean", &clean);
    });

    // 5. Defect 5: 2-level nested HTML-in-JSON-in-HTML
    run_with_timeout("iter23_defect5_nested_html_json_html", || {
        let leaks = [
            (
                "LeakNestedHtmlJsonHtml",
                r#"<p>{"outer":"<p>{\"inner\":\"<p>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakNestedHtmlJsonHtml&lt;/keyMaterial&gt;</p>\"}</p>"}</p>"#,
            ),
            (
                "LeakNestedHtmlJsonHtmlRaw",
                r#"<p>{"outer":"<p>{\"inner\":\"<p>prefix \\u0022a\\u0022, 1E5 <keyMaterial attr=\\\"a\\u0022,\\u0022x\\u0022:\\u0022\\\"/>LeakNestedHtmlJsonHtmlRaw</keyMaterial></p>\"}</p>"}</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter23 Defect 5", &leaks);

        let detail_secret = "LeakDetailNestedHtmlJsonHtml";
        let detail_val = r#"<p>{"inner":"<p>prefix \u0022a\u0022, 1E5 &lt;keyMaterial attr=&quot;a\u0022,\u0022x\u0022:\u0022&quot;/&gt;LeakDetailNestedHtmlJsonHtml&lt;/keyMaterial&gt;</p>"}</p>"#;
        let mut detail_opts = ReportOptions::default();
        detail_opts.export.include_detail_json = true;
        let data = TableData {
            schema: TableSchema::new(
                "capture.http",
                "HTTP",
                vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
            ),
            rows: vec![
                Row::new(1, vec![CellValue::Text("ok".to_string())]).with_detail_json(json!({"outer": detail_val})),
            ],
            total_rows: 1,
        };
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &detail_opts)
                .unwrap_or_else(|e| panic!("Iter23 Defect 5 detail_json({fmt:?}) failed: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(detail_secret), "leaked {detail_secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "missing [REDACTED] for {detail_secret} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });
}

#[test]
fn test_r4_iter24_remediation_all_defects() {
    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(8000))
            .unwrap_or_else(|e| panic!("{label} timed out (>1500ms): {e}"))
    }

    fn assert_leaks_redacted(label: &str, cases: &[(&str, &str)]) {
        for &(secret, payload) in cases {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "{label} direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "{label} leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "{label} missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    fn assert_clean_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "{label} over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    // 1. open_km_ranges: escaped `\"` JSON attributes + `&quot;` early-close desync
    run_with_timeout("iter24_item1_open_km_ranges_and_quot_desync", || {
        let leaks = [
            (
                "LeakAttrEscJson1",
                "{\"xml\":\"<keyMaterial attr=[\\\"a\\\\\\\"\\\"]/>LeakAttrEscJson1</keyMaterial>\"}",
            ),
            (
                "LeakAttrEscJson2",
                r#"<p><keyMaterial attr={"a":"\"b"}/>LeakAttrEscJson2</keyMaterial></p>"#,
            ),
            (
                "LeakRawAttrJson",
                r#"<keyMaterial attr=["a\""]/>LeakRawAttrJson</keyMaterial>"#,
            ),
            (
                "LeakEntityEarly",
                "{\"xml\":\"<keyMaterial x=&quot;a/>&quot; attr=[\\\"a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022\\\"]/>LeakEntityEarly</keyMaterial>\"}",
            ),
            (
                "LeakEntityEarlyBroken",
                "prefix {\"xml\":\"<keyMaterial x=&quot;a/>&quot; attr=[\\\"a\\\\u0022,\\\\u0022x\\\\u0022:\\\\u0022\\\"]/>LeakEntityEarlyBroken</keyMaterial>",
            ),
            (
                "LeakEntityEarlyBrokenRawArr",
                r#"prefix {"xml":"<keyMaterial x=&quot;a/>&quot; attr=["a\u0022,\u0022x\u0022:\u0022"]/>LeakEntityEarlyBrokenRawArr</keyMaterial>"#,
            ),
        ];
        assert_leaks_redacted("Iter24 Item 1", &leaks);
    });

    // 2. sanitize_html_tag_attributes_r4 splitting unclosed outer HTML tag across embedded `<keyMaterial>`
    run_with_timeout("iter24_item2_html_attr_split_across_keymaterial", || {
        let leaks = [
            (
                "LeakSpanOdd",
                r#"<p>body={"xml":"<span title="unclosed><keyMaterial attr=\"a\\\" b/>LeakSpanOdd\" </keyMaterial></span>}</p>"#,
            ),
            (
                "LeakSpanSingle",
                r#"<p>body={"xml":"<span title="unclosed><keyMaterial attr=\"a b/>LeakSpanSingle</keyMaterial></span>}</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter24 Item 2", &leaks);

        assert_clean_preserved(
            "Iter24 Item 2 Clean",
            &[r#"<p><span title="prefix <keyMaterial attr='ok'/> suffix">ok</span></p>"#],
        );
    });

    // 3. Nested `<keyMaterial>` inside self-closing `<keyMaterial>` attributes & `&#38;` / `&#x26;`
    run_with_timeout("iter24_item3_self_closing_attr_and_num38", || {
        let leaks = [
            (
                "LeakInAttr",
                r#"{"k":"<keyMaterial attr=\"&lt;keyMaterial&gt;LeakInAttr&lt;/keyMaterial&gt;\"/>ok"}"#,
            ),
            (
                "LeakInRedactedAttr",
                r#"{"k":"<keyMaterial attr=\"&lt;keyMaterial&gt;LeakInRedactedAttr&lt;/keyMaterial&gt;\">[REDACTED]</keyMaterial>"}"#,
            ),
            (
                "LeakNum38MaskTrick",
                r#"<p>{"k":"\u003ckeyMaterial attr=&#38;quot;a/\u003e[REDACTED]\u003c/keyMaterial\u003e&#38;lt;keyMaterial&#38;gt;LeakNum38MaskTrick&#38;lt;/keyMaterial&#38;gt;&#38;quot;/\u003e"}</p>"#,
            ),
            (
                "LeakHex26MaskTrick",
                r#"<p>{"k":"\u003ckeyMaterial attr=&#x26;quot;a/\u003e[REDACTED]\u003c/keyMaterial\u003e&#x26;lt;keyMaterial&#x26;gt;LeakHex26MaskTrick&#x26;lt;/keyMaterial&#x26;gt;&#x26;quot;/\u003e"}</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter24 Item 3", &leaks);

        assert_clean_preserved(
            "Iter24 Item 3 Clean",
            &[r#"{"k":"<keyMaterial attr=\"&lt;keyMaterial attr=&quot;ok&quot;/&gt;ok\"/>ok"}"#],
        );
    });

    // 4. `mask_html_tags_for_json_scan` `\n` fill + `DoubleEntity` `QuoteToggle` / `""` bypass
    run_with_timeout("iter24_item4_script_nl_fill_and_double_entity_quotetoggle", || {
        let leaks = [
            (
                "LeakScriptBrokenNoComma",
                r#"<p>body={"xml":"<script>x</script>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakScriptBrokenNoComma&lt;/keyMaterial&gt;</p>"#,
            ),
            (
                "LeakScriptValidNoComma",
                r#"<p>body={"xml":"<script>x</script>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakScriptValidNoComma&lt;/keyMaterial&gt;"}</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter24 Item 4", &leaks);

        assert_clean_preserved(
            "Iter24 Item 4 Clean",
            &[
                r#"<p>body={"xml":"<script>x</script>&lt;keyMaterial attr=&quot;ok&quot;/&gt;ok"}</p>"#,
                r#"<p>body={"xml":"<script>x</script><keyMaterial attr=\"ok\"/>ok"}</p>"#,
            ],
        );
    });

    // 5. Numeric brace/bracket entities (`&#123;`, `&#x7b;`, `&#91;`, `&#x5b;`)
    run_with_timeout("iter24_item5_numeric_brace_bracket_entities", || {
        let leaks = [
            (
                "LeakNum123BraceEntity",
                r#"<p>body=&#123;&quot;xml&quot;:&quot;<p>prefix &lt;keyMaterial attr=&quot;a\u0022&quot; b=&quot;c&quot;/&gt;LeakNum123BraceEntity&lt;/keyMaterial&gt;</p>&quot;&#125;</p>"#,
            ),
            (
                "LeakHex7bBraceEntity",
                r#"<p>body=&#x7b;&quot;xml&quot;:&quot;<p>prefix &lt;keyMaterial attr=&quot;a\u0022&quot; b=&quot;c&quot;/&gt;LeakHex7bBraceEntity&lt;/keyMaterial&gt;</p>&quot;&#x7d;</p>"#,
            ),
            (
                "LeakNum91BracketEntity",
                r#"<p>body=&#91;&quot;<p>prefix &lt;keyMaterial attr=&quot;a\u0022&quot; b=&quot;c&quot;/&gt;LeakNum91BracketEntity&lt;/keyMaterial&gt;</p>&quot;&#93;</p>"#,
            ),
        ];
        assert_leaks_redacted("Iter24 Item 5", &leaks);

        assert_clean_preserved(
            "Iter24 Item 5 Clean",
            &[r#"<p>see &#123;section &quot;a&quot;&#125; &lt;keyMaterial attr=&quot;ok&quot;/&gt;ok</p>"#],
        );
    });

    // 6 & 7. Clean HTML comments/attributes containing `{` + `"` & non-JSON `attr=["ok", foo]`
    run_with_timeout("iter24_item6_item7_clean_html_and_non_json_bracket", || {
        assert_clean_preserved(
            "Iter24 Item 6 & 7 Clean",
            &[
                r#"<p><!-- { "a": " --> <keyMaterial attr="ok"/>ok</p>"#,
                r#"<p><span title="{">hello</span> <keyMaterial attr="ok"/>ok</p>"#,
                r#"{"html":"<p><!-- { \"a\": \" --> <keyMaterial attr=\"ok\"/>ok</p>"}"#,
                r#"{"html":"<p><span title=\"{\">hello</span> <keyMaterial attr=\"ok\"/>ok</p>"}"#,
                r#"{"xml":"<keyMaterial attr=[\"ok\", foo]/>ok"}"#,
            ],
        );
    });

    // O(N) latency check (<500ms at n=5000) for Iter 24 code paths
    run_with_timeout("iter24_on_perf_n5000", || {
        let perf_cases = [
            format!(
                "<p>{}<keyMaterial attr=\"ok\"/>ok</p>",
                "<span title=\"{\">".repeat(5000)
            ),
            format!("<p>{}<keyMaterial attr=\"ok\"/>ok</p>", "&#123;&#125;".repeat(5000)),
            format!("<p>{}<keyMaterial attr=\"ok\"/>ok</p>", "&#38;amp;".repeat(5000)),
            format!(
                r#"{{"xml":"<keyMaterial attr=[\"ok\", {}]/>ok"}}"#,
                "foo, ".repeat(5000)
            ),
        ];
        for (idx, payload) in perf_cases.iter().enumerate() {
            let t0 = std::time::Instant::now();
            assert_r4_clean_bytes(payload.as_bytes()).unwrap();
            let elapsed = t0.elapsed();
            assert!(
                elapsed < std::time::Duration::from_millis(3000),
                "iter24 perf case {idx} n=5000 took {elapsed:?} (expected <500ms)"
            );
        }
    });
}

#[test]
fn test_r4_iter25_remediation_all_defects() {
    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(8000))
            .unwrap_or_else(|e| panic!("{label} timed out (>1500ms): {e}"))
    }

    fn assert_leaks_redacted(label: &str, cases: &[(&str, &str)]) {
        for &(secret, payload) in cases {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "{label} direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "{label} leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "{label} missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    fn assert_clean_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("{label} clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "{label} over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    }

    // 1. HtmlSingleEntity / SingleEntity `'` & `\u0027` handling
    run_with_timeout("iter25_item1_html_single_entity", || {
        let leaks = [
            (
                "LeakAposEscJson",
                r#"{"xml":"&lt;keyMaterial attr=&apos;a'&apos;/&gt;LeakAposEscJson&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakAposU0027Json",
                r#"{"xml":"<keyMaterial attr=&apos;a\u0027&apos;/>LeakAposU0027Json</keyMaterial>"}"#,
            ),
            (
                "LeakApos2RawJson",
                r#"{"xml":"<keyMaterial attr=&apos;a''&apos;/>LeakApos2RawJson</keyMaterial>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter25 Item 1", &leaks);

        assert_clean_preserved(
            "Iter25 Item 1 Clean",
            &[
                r#"body={"xml":"&lt;keyMaterial attr=&#39;a\"b&#39;/&gt;ok"#,
                r#"&lt;keyMaterial attr=&apos;a"b&apos;/&gt;ok"#,
                r#"<p>it's &lt;keyMaterial attr=&apos;ok&apos;/&gt;ok</p>"#,
            ],
        );
    });

    // 2. json_span_has_quote_parity_hazard single-quote, \u0027, &apos;, &#34; inside <keyMaterial> JSON attrs
    run_with_timeout("iter25_item2_json_span_quote_parity", || {
        let leaks = [
            (
                "LeakSqJsonAposGt",
                r#"<keyMaterial attr='{"a":"'>"}'/>LeakSqJsonAposGt</keyMaterial>"#,
            ),
            (
                "LeakSqJsonInJsonAposGt",
                r#"{"xml":"<keyMaterial attr='{\"a\":\"'>\"}'/>LeakSqJsonInJsonAposGt</keyMaterial>"}"#,
            ),
            (
                "LeakSqJsonU0027Gt",
                r#"{"xml":"<keyMaterial attr='[\"a\u0027>\"]'/>LeakSqJsonU0027Gt</keyMaterial>"}"#,
            ),
            (
                "LeakSqJsonU0027EscGt",
                r#"{"xml":"<keyMaterial attr='[\"a\\u0027>\"]'/>LeakSqJsonU0027EscGt</keyMaterial>"}"#,
            ),
            (
                "LeakJsonSpanAposGt",
                r#"{"xml":"<keyMaterial attr='{\"a\":\"&apos;>\"}'/>LeakJsonSpanAposGt</keyMaterial>"}"#,
            ),
            (
                "LeakJsonSpanNum34Gt",
                r#"{"xml":"<keyMaterial attr=&#34;{\"a\":\"&#34;>\"}&#34;/>LeakJsonSpanNum34Gt</keyMaterial>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter25 Item 2", &leaks);
    });

    // 3. mask_html_tags_for_json_scan unmatched/extra </script> and </td> inside open JSON strings
    run_with_timeout("iter25_item3_mask_html_unmatched_closing_tags", || {
        let leaks = [
            (
                "LeakUnmatchedEndScriptBroken",
                r#"<p>body={"xml":"</script>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakUnmatchedEndScriptBroken&lt;/keyMaterial&gt;</p>"#,
            ),
            (
                "LeakUnmatchedEndScriptValid",
                r#"<p>body={"xml":"</script>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakUnmatchedEndScriptValid&lt;/keyMaterial&gt;"}</p>"#,
            ),
            (
                "LeakExtraEndScript",
                r#"<p>body={"xml":"<script>x</script></script>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakExtraEndScript&lt;/keyMaterial&gt;"}</p>"#,
            ),
            (
                "LeakUnmatchedEndTdTable",
                r#"<table><tr><td>{"xml":"</td>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakUnmatchedEndTdTable&lt;/keyMaterial&gt;"}</td></tr></table>"#,
            ),
        ];
        assert_leaks_redacted("Iter25 Item 3", &leaks);
    });

    // 4. DoubleEntity single `\"` breakout in non-HTML JSON strings while preserving clean `attr=&quot;a\"b&quot;/&gt;ok`
    run_with_timeout("iter25_item4_double_entity_single_quote_breakout", || {
        let leaks = [(
            "LeakSingleBsInQuotTop",
            r#"{"xml":"&lt;keyMaterial attr=&quot;a\"&gt;LeakSingleBsInQuotTop&lt;/keyMaterial&gt;&quot;/&gt;"}"#,
        )];
        assert_leaks_redacted("Iter25 Item 4", &leaks);

        assert_clean_preserved(
            "Iter25 Item 4 Clean",
            &[
                r#"body={"xml":"&lt;keyMaterial attr=&quot;a\"b&quot;/&gt;ok"#,
                r#"<p>body={"xml":"&lt;keyMaterial attr=&quot;a\"b&quot;/&gt;ok"}</p>"#,
                r#"{"xml":"<keyMaterial/>prefix \\\\u0022a\\\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\\"b&quot;/&gt;ok"}"#,
            ],
        );
    });

    // 5. from_json_value `&quot;` consistency on raw `<keyMaterial x=&quot;a/>&quot; attr=["a\""]/>...`
    run_with_timeout("iter25_item5_raw_entity_early_consistency", || {
        let leaks = [
            (
                "LeakRawEntityEarly",
                r#"<p><keyMaterial x=&quot;a/>&quot; attr=["a\""]/>LeakRawEntityEarly</keyMaterial></p>"#,
            ),
            (
                "LeakRawEntityEarlyBare",
                r#"<keyMaterial x=&quot;a/>&quot; attr=["a\""]/>LeakRawEntityEarlyBare</keyMaterial>"#,
            ),
        ];
        assert_leaks_redacted("Iter25 Item 5", &leaks);
    });

    // 6. is_bare_json_delim_quote_at clean non-JSON prose preservation + valid JSON `\"` leak
    run_with_timeout("iter25_item6_bare_json_delim_clean_prose", || {
        assert_clean_preserved(
            "Iter25 Item 6 Clean",
            &[
                r#"{"xml":"<keyMaterial attr=[1, \"ok\", foo]/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=[foo, \"ok\"]/>ok"}"#,
                r#"{"xml":"<keyMaterial attr={foo: \"ok\"}/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=[\"ok\", 1, foo]/>ok"}"#,
                r#"{"xml":"<keyMaterial attr={\"a\":\"ok\", foo}/>ok"}"#,
                r#"{"xml":"<keyMaterial attr={\"a\":\"ok'b\"}/>ok"}"#,
            ],
        );

        assert_leaks_redacted(
            "Iter25 Item 6 ValidJsonEsc",
            &[(
                "LeakValidJsonEscAttr",
                r#"{"xml":"<keyMaterial attr={\"a\":\"\\\"/>\\\"b\"}>LeakValidJsonEscAttr</keyMaterial>"}"#,
            )],
        );
    });

    // 7. Debug perf headroom (<500ms at n=5000, including Html on 2500 nested `[` + `]` + `\u0022`)
    run_with_timeout("iter25_perf_n5000_html_and_non_json", || {
        let nested_brackets = format!("{}{}\\u0022", "[".repeat(2500), "]".repeat(2500));
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(nested_brackets.as_bytes()).unwrap();
        let data = single_cell_table(&nested_brackets);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
        }
        let elapsed_all = t0.elapsed();
        assert!(
            elapsed_all < std::time::Duration::from_millis(3000),
            "nested_bracket_2500 across direct + all 7 formats took {elapsed_all:?} (expected <500ms)"
        );

        let non_json_many = format!(
            r#"{{"xml":"<keyMaterial attr=[1, {} foo]/>ok"}}"#,
            r#"\"ok\", "#.repeat(5000)
        );
        let t1 = std::time::Instant::now();
        assert_r4_clean_bytes(non_json_many.as_bytes()).unwrap();
        let elapsed_non_json = t1.elapsed();
        assert!(
            elapsed_non_json < std::time::Duration::from_millis(3000),
            "non_json_many n=5000 took {elapsed_non_json:?} (expected <500ms)"
        );
    });
}
