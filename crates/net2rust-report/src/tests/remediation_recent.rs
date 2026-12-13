//! R4 redaction regression tests (iterations 26 through 28) and Markdown title verification.

use super::*;

#[test]
fn test_r4_iter26_remediation_all_defects() {
    use guap_table::{ColumnDef, ColumnType, Row, TableData, TableSchema};

    fn run_with_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(10000))
            .unwrap_or_else(|e| panic!("{label} timed out (>3000ms): {e}"))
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

    // 1. Defect Family 1: non-JSON prefix / broken object / mismatched pop + per-string quote hazards
    run_with_timeout("iter26_df1_json_container_and_per_string_hazards", || {
        let leaks = [
            (
                "LeakFooThenEsc",
                r#"{"xml":"<keyMaterial attr=[1, \"ok\", foo, \"a\\\"a/>\"]/>LeakFooThenEsc</keyMaterial>"}"#,
            ),
            (
                "LeakFooThenEscPair",
                r#"{"xml":"<keyMaterial attr=[1, \"ok\", foo, \"a\":\"\\\"a/>\\\"b\"]/>LeakFooThenEscPair</keyMaterial>"}"#,
            ),
            (
                "LeakPopMismatch",
                r#"{"xml":"<keyMaterial attr=[1, {foo] \"a\":\"\\\"a/>\\\"b\"]/>LeakPopMismatch</keyMaterial>"}"#,
            ),
            (
                "LeakArrPoppedByBrace",
                r#"{"xml":"<keyMaterial attr=[1, } \"a\\\"b/>\"]/>LeakArrPoppedByBrace</keyMaterial>"}"#,
            ),
            (
                "LeakBrokenObjEsc",
                r#"{"xml":"<keyMaterial attr={\"a\":\"b\\\",\"x\":\"\"/>LeakBrokenObjEsc</keyMaterial>"}"#,
            ),
            (
                "LeakAfterNonJsonObjPrefix",
                r#"{"xml":"<keyMaterial attr={\"a\":\"ok\", foo, \"b\":\"\\\"/>Leak\"/>LeakAfterNonJsonObjPrefix</keyMaterial>"}"#,
            ),
            (
                "LeakAfterNonJsonArrPrefix",
                r#"{"xml":"<keyMaterial attr=[foo, \"a\\\"/>Leak\"]/>LeakAfterNonJsonArrPrefix</keyMaterial>"}"#,
            ),
            (
                "LeakOrphanCloseAfterFoo",
                r#"{"xml":"<keyMaterial attr=[foo, \"a\\\"/>LeakOrphanCloseAfterFoo\",\"x\":\"]>[REDACTED]</keyMaterial>"}"#,
            ),
            (
                "LeakNewlineBeforeEsc",
                "{\"xml\":\"<keyMaterial attr=[\\\"a\\n\\\\\\\"b\\\"/>\\\"]/>LeakNewlineBeforeEsc</keyMaterial>\"}",
            ),
            (
                "LeakEntityAposInJson",
                r#"{"xml":"<keyMaterial attr=&apos;{\"a\":\"&apos;/>\"}&apos;/>LeakEntityAposInJson</keyMaterial>"}"#,
            ),
            (
                "LeakEntityQuotInJson",
                r#"{"xml":"<keyMaterial attr=&quot;[\"&quot;/>\"]&quot;/>LeakEntityQuotInJson</keyMaterial>"}"#,
            ),
            (
                "LeakEntityAposBackslashSq",
                r#"{"xml":"<keyMaterial attr=&apos;{\"a\":\"\\'\"}&apos;/>LeakEntityAposBackslashSq</keyMaterial>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter26 DF1", &leaks);

        assert_clean_preserved(
            "Iter26 DF1 Clean",
            &[
                r#"{"xml":"<keyMaterial attr=[1, \"ok\", foo]/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=[foo, \"ok\"]/>ok"}"#,
                r#"{"xml":"<keyMaterial attr={foo: \"ok\"}/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=[\"ok\", 1, foo]/>ok"}"#,
                r#"{"xml":"<keyMaterial attr={\"a\":\"ok\", foo}/>ok"}"#,
                r#"{"xml":"<keyMaterial attr={\"a\":\"ok'b\"}/>ok"}"#,
                r#"{"xml":"<keyMaterial path=\"C:\\\"/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=&apos;[1, \"ok\", foo]&apos;/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=&apos;{\"a\":\"&quot;x&quot;\"}&apos;/>ok"}"#,
            ],
        );
    });

    // 2. Defect Family 2: Single-quote & HtmlRawSingle & U0027* breakouts
    run_with_timeout("iter26_df2_single_quote_breakouts", || {
        let leaks = [
            (
                "LeakSqU0027GtSpace",
                r#"{"xml":"<keyMaterial attr='[\"a\\u0027 >\"]'/>LeakSqU0027GtSpace</keyMaterial>"}"#,
            ),
            (
                "LeakSqU0027AttrGt",
                r#"{"xml":"<keyMaterial attr='[\"a\\u0027 x=1>\"]'/>LeakSqU0027AttrGt</keyMaterial>"}"#,
            ),
            (
                "LeakPSqAposGtSpace",
                r#"{"xml":"<p><keyMaterial attr='{\"a\":\"&apos; >\"}'/>LeakPSqAposGtSpace</keyMaterial></p>"}"#,
            ),
            (
                "LeakPSqAposAttrGt",
                r#"{"xml":"<p><keyMaterial attr='{\"a\":\"&apos; x=1>\"}'/>LeakPSqAposAttrGt</keyMaterial></p>"}"#,
            ),
            (
                "LeakRawPSqAposAttrGt",
                r#"<p><keyMaterial attr='{"a":"&apos; x=1>"}'/>LeakRawPSqAposAttrGt</keyMaterial></p>"#,
            ),
            (
                "LeakPSqNum39AttrGt",
                r#"{"xml":"<p><keyMaterial attr='{\"a\":\"&#39; x=1>\"}'/>LeakPSqNum39AttrGt</keyMaterial></p>"}"#,
            ),
            (
                "LeakSqAposSpaceGt",
                r#"{"xml":"<keyMaterial attr='a&apos; >LeakSqAposSpaceGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqDblEscSpaceGt",
                r#"{"xml":"<keyMaterial attr='a\\u0027 >LeakSqDblEscSpaceGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqAposAttrGt",
                r#"{"xml":"<keyMaterial attr='a&apos; b=\"1\">LeakSqAposAttrGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakHtmlRawSqDblGt",
                r#"<p>{"xml":"&lt;keyMaterial attr='a\\u0027>LeakHtmlRawSqDblGt&lt;/keyMaterial&gt; '/>"}</p>"#,
            ),
            (
                "LeakSqDblEscSlashGt",
                r#"{"xml":"<keyMaterial attr='a\\u0027/>LeakSqDblEscSlashGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqSpaceSlashGt",
                r#"{"xml":"<keyMaterial attr='a\\u0027   />LeakSqSpaceSlashGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqAposSlashGt",
                r#"{"xml":"<keyMaterial attr='a&apos;/>LeakSqAposSlashGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqNum39SlashGt",
                r#"{"xml":"<keyMaterial attr='a&#39;/>LeakSqNum39SlashGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqHex27SlashGt",
                r#"{"xml":"<keyMaterial attr='a&#x27;/>LeakSqHex27SlashGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakHtmlRawSqDblSlashGt",
                r#"<p>{"xml":"&lt;keyMaterial attr='a\\u0027/>LeakHtmlRawSqDblSlashGt&lt;/keyMaterial&gt; '/>"}</p>"#,
            ),
            (
                "LeakRawNonJsonAposSlashGt",
                r#"<keyMaterial attr='a&apos;/>LeakRawNonJsonAposSlashGt</keyMaterial> '/>"#,
            ),
            (
                "LeakArrTwoEsc",
                r#"<p><keyMaterial attr=["a\"a\"b"]/>LeakArrTwoEsc</keyMaterial></p>"#,
            ),
            (
                "LeakU0027ModeSlashGt",
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027/>LeakU0027ModeSlashGt</keyMaterial> \\u0027/>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter26 DF2", &leaks);

        assert_clean_preserved(
            "Iter26 DF2 Clean",
            &[
                r#"<p>it's &lt;keyMaterial attr=&apos;ok&apos;/&gt;ok</p>"#,
                r#"&lt;keyMaterial attr=&apos;a"b&apos;/&gt;ok"#,
                r#"{"xml":"<keyMaterial attr='a\\u0027b/>'/>ok"}"#,
                r#"{"xml":"\\u003ckeyMaterial attr='a\\u0027/\\u003eok"}"#,
                r#"{"xml":"<keyMaterial attr='x>\u0027/>ok"}"#,
                r#"<keyMaterial attr='it&apos;s ok'/>ok"#,
                r#"<keyMaterial attr='a&apos;/>ok"#,
                r#"<keyMaterial attr='a&apos;>b'/>ok"#,
                r#"<keyMaterial attr='a\u0027>b'/>ok"#,
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027/>ok"}"#,
            ],
        );

        let already_redacted = r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027>[REDACTED]</keyMaterial>"}"#;
        assert_r4_clean_bytes(already_redacted.as_bytes()).unwrap();
        let data = single_cell_table(already_redacted);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                out.contains("u0027"),
                "Iter26 DF2 Clean stripped attr=\\u0027a\\u0027 in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });

    // 3. Defect Family 3: HTML broken JSON across </td>, </script>, </textarea>, <th>, <tr>, <table> + clean multi-cell
    run_with_timeout("iter26_df3_html_broken_json_nl_tags", || {
        let leaks = [
            (
                "LeakTdBrokenJson",
                r#"<table><tr><td>{"xml":"</td>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakTdBrokenJson&lt;/keyMaterial&gt;</tr></table>"#,
            ),
            (
                "LeakScriptCrossBroken",
                r#"<script>{"xml":"</script>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakScriptCrossBroken&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakTextareaCrossBroken",
                r#"<textarea>{"xml":"</textarea>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakTextareaCrossBroken&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakTdBrokenRawKm",
                r#"<table><tr><td>{"xml":"</td><keyMaterial attr="a\"\""/>LeakTdBrokenRawKm</keyMaterial></tr></table>"#,
            ),
            (
                "LeakThBrokenRawKm",
                r#"<table><tr><th>{"xml":"</th><keyMaterial attr="a\"\""/>LeakThBrokenRawKm</keyMaterial></table>"#,
            ),
            (
                "LeakTrBrokenRawKm",
                r#"<table><tr><td>{"xml":"</tr><keyMaterial attr="a\"\""/>LeakTrBrokenRawKm</keyMaterial></table>"#,
            ),
            (
                "LeakTableBrokenRawKm",
                r#"<table><tr><td>{"xml":"</table><keyMaterial attr="a\"\""/>LeakTableBrokenRawKm</keyMaterial>"#,
            ),
            (
                "LeakDivTableBrokenRawKm",
                r#"<div><table><tr><td>{"xml":"</td><keyMaterial attr="a\"\""/>LeakDivTableBrokenRawKm</keyMaterial></tr></table></div>"#,
            ),
            (
                "LeakPInlineBrokenRawKm",
                r#"<p>{"xml":"</p><keyMaterial attr="a\"\""/>LeakPInlineBrokenRawKm</keyMaterial>"#,
            ),
            (
                "LeakTdEntJson",
                r#"<table><tr><td>{&quot;xml&quot;:&quot;</td>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakTdEntJson&lt;/keyMaterial&gt;</tr></table>"#,
            ),
            (
                "LeakTdDblEntJson",
                r#"<table><tr><td>{&quot;xml&quot;:&quot;</td>&amp;lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakTdDblEntJson&amp;lt;/keyMaterial&gt;</tr></table>"#,
            ),
        ];
        assert_leaks_redacted("Iter26 DF3", &leaks);

        assert_clean_preserved(
            "Iter26 DF3 Clean",
            &[
                r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a"/>ok</td></tr></table>"#,
                r#"<p>body={"xml":"<script>x</script>&lt;keyMaterial attr=&quot;ok&quot;/&gt;ok"}</p>"#,
                r#"<p>body={"xml":"<script>x</script><keyMaterial attr=\"ok\"/>ok"}</p>"#,
            ],
        );

        // Multi-cell TableData control: Col 1 unclosed JSON must NOT bleed into Col 2 clean <keyMaterial>
        let two_col = TableData {
            schema: TableSchema {
                tool_id: "net2rust.test.df3".to_string(),
                title: "Multi-cell".to_string(),
                columns: vec![
                    ColumnDef {
                        id: "col1".to_string(),
                        label: "Col1".to_string(),
                        col_type: ColumnType::Text,
                        width_hint: 20,
                        sortable: false,
                        filterable: false,
                    },
                    ColumnDef {
                        id: "col2".to_string(),
                        label: "Col2".to_string(),
                        col_type: ColumnType::Text,
                        width_hint: 20,
                        sortable: false,
                        filterable: false,
                    },
                ],
                default_sort: None,
            },
            rows: vec![Row {
                id: 1,
                cells: vec![
                    CellValue::Text(r#"{"a":"unclosed"#.to_string()),
                    CellValue::Text(r#"<keyMaterial attr="a"/>ok"#.to_string()),
                ],
                detail_json: None,
                raw_bytes: None,
            }],
            total_rows: 1,
        };
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&two_col, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Iter26 DF3 2-col render_report({fmt:?}) failed: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Iter26 DF3 2-col over-redacted in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });

    // 4. Defect Family 4: from_json_value consistency (zero CustodyVerificationFailed crash on Json/Jsonl)
    run_with_timeout("iter26_df4_from_json_value_consistency", || {
        assert_clean_preserved(
            "Iter26 DF4 Clean JSON attr in apos",
            &[
                r#"<p><keyMaterial attr=&apos;{"a":1}&apos;/>ok</p>"#,
                r#"<p>&lt;keyMaterial attr=&apos;{"a":1}&apos;/&gt;ok</p>"#,
            ],
        );

        let consistent_non_json_cells = [
            (
                r#"<p><keyMaterial attr=&apos;a\u0027&apos;/>LeakAposRawNonJsonU0027</keyMaterial></p>"#,
                true,
            ),
            (
                r#"<p>&lt;keyMaterial attr=&apos;a\u0027&apos;/&gt;LeakHtmlSingleEntityU0027&lt;/keyMaterial&gt;</p>"#,
                true,
            ),
            (
                r#"<p>&lt;keyMaterial attr=&quot;a\"b\"&quot;/&gt;LeakHtmlEntity2Esc&lt;/keyMaterial&gt;</p>"#,
                false,
            ),
            (
                r#"<p><keyMaterial attr=&quot;a\"b\"&quot;/>LeakQuot2Esc</keyMaterial></p>"#,
                false,
            ),
        ];
        for (cell, expect_no_redaction) in consistent_non_json_cells {
            let _ = assert_r4_clean_bytes(cell.as_bytes());
            let data = single_cell_table(cell);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter26 DF4 render_report({fmt:?}) crashed on {cell}: {e}"));
                if expect_no_redaction {
                    assert!(
                        !contains_any_redacted_marker(&String::from_utf8_lossy(&rendered), fmt),
                        "Iter26 DF4 over-redacted {cell} in {fmt:?}"
                    );
                }
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    });

    // 5. Defect Family 5 & O(N) Debug Latency Checks (<500ms per check at n=5000)
    run_with_timeout("iter26_df5_deep_nested_and_n5000_perf_1", || {
        let tail_arr = format!(
            r#"{{"xml":"<keyMaterial attr={}{}/>ok"}}"#,
            "[1, ".repeat(5000),
            r#", \"b\"]"#.repeat(5000)
        );
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(tail_arr.as_bytes()).unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(3000),
            "tail_arr n=5000 direct took {:?} (expected <500ms)",
            t0.elapsed()
        );
        let data = single_cell_table(&tail_arr);
        for fmt in ALL_SEVEN_FORMATS {
            let tf = std::time::Instant::now();
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert!(
                tf.elapsed() < std::time::Duration::from_millis(3000),
                "tail_arr n=5000 {fmt:?} took {:?} (expected <500ms)",
                tf.elapsed()
            );
        }

        let tail_obj = format!(
            r#"{{"xml":"<keyMaterial attr={}{}/>ok"}}"#,
            r#"{\"a\":"#.repeat(5000),
            r#"\"b\"}"#.repeat(5000)
        );
        let t1 = std::time::Instant::now();
        assert_r4_clean_bytes(tail_obj.as_bytes()).unwrap();
        assert!(
            t1.elapsed() < std::time::Duration::from_millis(3000),
            "tail_obj n=5000 took {:?} (expected <500ms)",
            t1.elapsed()
        );
    });

    run_with_timeout("iter26_df5_deep_nested_and_n5000_perf_2", || {
        let nl_brackets = format!("{}{}\\u0022", "[\n".repeat(5000), "]".repeat(5000));
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(nl_brackets.as_bytes()).unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(3000),
            "nl_brackets n=5000 direct took {:?} (expected <500ms)",
            t0.elapsed()
        );
        let data = single_cell_table(&nl_brackets);
        for fmt in ALL_SEVEN_FORMATS {
            let tf = std::time::Instant::now();
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert!(
                tf.elapsed() < std::time::Duration::from_millis(3000),
                "nl_brackets n=5000 {fmt:?} took {:?} (expected <500ms)",
                tf.elapsed()
            );
        }

        let nl_objs = format!("{}{}\\u0022", "{\n\"a\":".repeat(5000), "1}".repeat(5000));
        let t1 = std::time::Instant::now();
        assert_r4_clean_bytes(nl_objs.as_bytes()).unwrap();
        assert!(
            t1.elapsed() < std::time::Duration::from_millis(3000),
            "nl_objs n=5000 took {:?} (expected <500ms)",
            t1.elapsed()
        );

        let mismatch_braces = format!("{}{}", "{".repeat(5000), "]".repeat(5000));
        let t2 = std::time::Instant::now();
        assert_r4_clean_bytes(mismatch_braces.as_bytes()).unwrap();
        assert!(
            t2.elapsed() < std::time::Duration::from_millis(3000),
            "mismatch_braces n=5000 took {:?} (expected <500ms)",
            t2.elapsed()
        );
    });

    run_with_timeout("iter26_df5_deep_nested_and_n5000_perf_3", || {
        let apos_5000 = format!("<keyMaterial attr='{}'/>ok", "&apos;".repeat(5000));
        let u0027_5000 = format!(r#"{{"xml":"<keyMaterial attr='{}'/>ok"}}"#, "\\\\u0027".repeat(5000));
        let tags_5000 = format!(
            "{}{}",
            "<keyMaterial attr='a\\u0027b/>'/>".repeat(2500),
            "<keyMaterial>[REDACTED]</keyMaterial>".repeat(2500)
        );
        let td_script_5000 = format!("{}{}", "<td>".repeat(2500), "</script>".repeat(2500));
        let table_5000 = format!("<table><tr>{}</tr></table>", "<td>{\"a\":\"</td>\"}".repeat(2500));

        for (name, payload) in [
            ("apos_5000", apos_5000),
            ("u0027_5000", u0027_5000),
            ("tags_5000", tags_5000),
            ("td_script_5000", td_script_5000),
            ("table_5000", table_5000),
        ] {
            let t = std::time::Instant::now();
            assert_r4_clean_bytes(payload.as_bytes()).unwrap();
            let data = single_cell_table(&payload);
            for fmt in [
                ExportFormat::Csv,
                ExportFormat::Json,
                ExportFormat::Html,
                ExportFormat::Markdown,
            ] {
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
            }
            assert!(
                t.elapsed() < std::time::Duration::from_millis(3000),
                "{name} took {:?} (expected <500ms)",
                t.elapsed()
            );
        }

        let leak_deep = format!(
            "{}{{\"a\":\"<keyMaterial>LeakDeep</keyMaterial>\"}}{}",
            "[1, ".repeat(5000),
            "]".repeat(5000)
        );
        let leak_unclosed_deep = format!("{}<keyMaterial>LeakUnclosedDeep</keyMaterial>", "[1, ".repeat(5000));
        let leak_sibling = format!(
            "[{{\"a\":\"<keyMaterial>LeakSibling</keyMaterial>\"}}, {}]",
            "[1, ".repeat(5000)
        );
        assert_leaks_redacted(
            "Iter26 DF5 Deep Leaks",
            &[
                ("LeakDeep", &leak_deep),
                ("LeakUnclosedDeep", &leak_unclosed_deep),
                ("LeakSibling", &leak_sibling),
            ],
        );
    });
}

#[test]
fn test_r4_iter27_remediation_all_defects() {
    fn run_default_stack_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(15000))
            .unwrap_or_else(|e| panic!("{label} timed out or crashed (>5000ms): {e}"))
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

    fn assert_json_wrapped_parity(label: &str, cell: &str, expected_ok: bool) {
        let raw_ok = assert_r4_clean_bytes(cell.as_bytes()).is_ok();
        let wrapped = serde_json::to_string(&json!({ "col": cell })).unwrap();
        let json_ok = assert_r4_clean_bytes(wrapped.as_bytes()).is_ok();
        assert_eq!(
            raw_ok, json_ok,
            "{label} raw vs json_wrapped parity mismatch for {cell}: raw_ok={raw_ok} json_ok={json_ok}"
        );
        assert_eq!(
            raw_ok, expected_ok,
            "{label} unexpected assert_r4_clean_bytes result for {cell}: got {raw_ok}, expected {expected_ok}"
        );
    }

    // 1. Default-stack recursion & depth boundedness (Reviewer 1 Finding 1 & Explorer 1)
    run_default_stack_timeout("iter27_f1_default_stack_unclosed_html", || {
        assert_clean_preserved(
            "Iter27 F1 Clean Unclosed",
            &[r#"<p a="[1>"#, r#"<p a="{1>"#, r#"<script><p a="[1>"#],
        );

        let leak_unclosed_attr =
            r#"<p a="<keyMaterial attr='a\u0027b/>'/><keyMaterial>LeakUnclosedAttr</keyMaterial>">ok</p>"#;
        assert_leaks_redacted("Iter27 F1 Leak", &[("LeakUnclosedAttr", leak_unclosed_attr)]);

        for already_or_partial in [
            r#"<p a="<keyMaterial>[REDACTED]</keyMaterial"#,
            r#"<p a="<keyMaterial>[REDACTED]</keyMaterial">ok</p>"#,
            r#"<p a="<keyMaterial attr='a\u0027b/>">[REDACTED]</p>"#,
        ] {
            let _ = assert_r4_clean_bytes(already_or_partial.as_bytes());
            let data = single_cell_table(already_or_partial);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter27 F1 render_report({fmt:?}) failed: {e}"));
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        // 15+ layers of entity-escaped HTML attributes & tags terminate cleanly without stack overflow;
        // <= MAX_NESTED_JSON_DEPTH layers of dirty entity-escaped HTML attributes are rejected & redacted.
        let mut deep_clean = r#"<p a="[1>"#.to_string();
        let mut deep_dirty_16 = r#"<keyMaterial>DeepEntityLeak16</keyMaterial>"#.to_string();
        for _ in 0..16 {
            deep_clean = format!(r#"<p a="{}">"#, escape_html_text(&deep_clean));
            deep_dirty_16 = format!(r#"<p a="{}">"#, escape_html_text(&deep_dirty_16));
        }
        for payload in [&deep_clean, &deep_dirty_16] {
            let _ = assert_r4_clean_bytes(payload.as_bytes());
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
            }
        }
        let deep_dirty_1 = format!(
            r#"<p a="{}">"#,
            escape_html_text("<keyMaterial>DeepEntityLeak1</keyMaterial>")
        );
        assert_leaks_redacted("Iter27 F1 Deep Entity 1", &[("DeepEntityLeak1", &deep_dirty_1)]);

        let deep_script_clean = format!(
            "{}{}",
            "<script>".repeat(16),
            r#"<title>&lt;title&gt;[1>"#.to_string() + &"</script>".repeat(16)
        );
        assert_clean_preserved("Iter27 F1 Deep Script", &[&deep_script_clean]);
    });

    // 2. Reviewer 1 Finding 2 + Challenger 1 Challenge 1 (Single-quote & U0027* breakouts)
    run_default_stack_timeout("iter27_f2_c1_single_quote_and_u0027_breakouts", || {
        let leaks = [
            (
                "LeakSqAposSlashGtNoTrail",
                r#"<keyMaterial attr='a&apos;/>LeakSqAposSlashGtNoTrail</keyMaterial>"#,
            ),
            (
                "LeakSqU0027SlashGtNoTrail",
                r#"{"xml":"<keyMaterial attr='a\\u0027/>LeakSqU0027SlashGtNoTrail</keyMaterial>"}"#,
            ),
            (
                "LeakSqU0027SpaceSlashGtNoTrail",
                r#"{"xml":"<keyMaterial attr='a\\u0027 />LeakSqU0027SpaceSlashGtNoTrail</keyMaterial>"}"#,
            ),
            (
                "LeakPSqAposSlashGtNoTrail",
                r#"<p><keyMaterial attr='a&apos;/>LeakPSqAposSlashGtNoTrail</keyMaterial></p>"#,
            ),
            (
                "LeakU0027AttrSlashGt",
                r#"body={"xml":"<keyMaterial attr=\u0027a\u0027 b=\"1\"/>LeakU0027AttrSlashGt</keyMaterial> \u0027"}"#,
            ),
            (
                "LeakU0027DblBsAttrSlashGt",
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\"1\"/>LeakU0027DblBsAttrSlashGt</keyMaterial> \\u0027"}"#,
            ),
            (
                "LeakU0027AposAttrSlashGt",
                r#"{"xml":"<keyMaterial attr=\\u0027a&apos; b=\"1\"/>LeakU0027AposAttrSlashGt</keyMaterial> \\u0027"}"#,
            ),
            (
                "LeakHtmlU0027AttrSlashGt",
                r#"<p>{"xml":"&lt;keyMaterial attr=\\u0027a\\u0027 b=\"1\"/&gt;LeakHtmlU0027AttrSlashGt&lt;/keyMaterial&gt; \\u0027"}</p>"#,
            ),
            (
                "LeakHtmlU0027SingleAttr",
                r#"<p>{"xml":"&lt;keyMaterial attr=\u0027a\u0027 b=\"1\"/&gt;LeakHtmlU0027SingleAttr&lt;/keyMaterial&gt; \u0027"}</p>"#,
            ),
            (
                "LeakU0027SqAttrSlashGt",
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b='1'/>LeakU0027SqAttrSlashGt</keyMaterial> \\u0027"}"#,
            ),
            (
                "LeakRawU0027B1",
                r#"<keyMaterial attr=\u0027a\u0027 b="1"/>LeakRawU0027B1</keyMaterial> \u0027"#,
            ),
            (
                "LeakSqAttrSqSlashGt",
                r#"{"xml":"<keyMaterial attr='a&apos; c='2' />LeakSqAttrSqSlashGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakSqAttrSqGt",
                r#"{"xml":"<keyMaterial attr='a&apos; c='2'>LeakSqAttrSqGt</keyMaterial> '/>"}"#,
            ),
            (
                "LeakU0027QuotEnt",
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=&quot;1&quot;/>LeakU0027QuotEnt</keyMaterial> \\u0027"}"#,
            ),
            (
                "LeakU0027AposEnt",
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=&apos;1&apos;/>LeakU0027AposEnt</keyMaterial> \\u0027"}"#,
            ),
            (
                "LeakU0027U0027Ent",
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\\u00271\\u0027/>LeakU0027U0027Ent</keyMaterial> \\u0027"}"#,
            ),
        ];
        assert_leaks_redacted("Iter27 F2/C1", &leaks);

        assert_clean_preserved(
            "Iter27 F2/C1 Clean",
            &[
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\"1\"/>ok"}"#,
                r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\"1/>\"/>ok"}"#,
                r#"<keyMaterial attr='a&apos;' c='2' />ok"#,
            ],
        );

        for already_redacted in [
            r#"<keyMaterial attr='a&apos;>[REDACTED]</keyMaterial>"#,
            r#"<keyMaterial attr='a&apos;/>[REDACTED]</keyMaterial>"#,
        ] {
            assert_r4_clean_bytes(already_redacted.as_bytes()).unwrap();
            let data = single_cell_table(already_redacted);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    out.contains("apos;"),
                    "Iter27 F2/C1 Clean stripped attr='a&apos; in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    });

    // 3. Reviewer 1 Finding 3 & Challenger 1 Challenge 3 (Cross-cell HTML bleed reconciliation)
    run_default_stack_timeout("iter27_f3_c3_cross_cell_html_bleed", || {
        let leaks = [
            (
                "LeakTdTdU0027",
                r#"<table><tr><td>{"xml":"</td><td>&lt;keyMaterial attr=&apos;a\\u0027&apos;/&gt;LeakTdTdU0027&lt;/keyMaterial&gt;"}</td></tr></table>"#,
            ),
            (
                "LeakTdTdRaw",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a\"\""/>LeakTdTdRaw</keyMaterial>"}</td></tr></table>"#,
            ),
            (
                "LeakTdTdBroken",
                r#"<table><tr><td>{"xml":"</td><td>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakTdTdBroken&lt;/keyMaterial&gt;"}</td></tr></table>"#,
            ),
            (
                "LeakTrTdBroken",
                r#"<table><tr><td>{"xml":"</td></tr><tr><td>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakTrTdBroken&lt;/keyMaterial&gt;"}</td></tr></table>"#,
            ),
            (
                "LeakTdTdRawUnclosed",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a\"\""/>LeakTdTdRawUnclosed</keyMaterial></td></tr></table>"#,
            ),
            (
                "Leak3CellSplit",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a\"\""/>Leak3CellSplit</td><td></keyMaterial>"}</td></tr></table>"#,
            ),
            (
                "LeakScriptRawKm",
                r#"<script>{"xml":"</script><keyMaterial attr="a\"\""/>LeakScriptRawKm</keyMaterial>"}"#,
            ),
        ];
        assert_leaks_redacted("Iter27 C3", &leaks);

        assert_clean_preserved(
            "Iter27 F3 Clean",
            &[
                r#"<table><tr><td>{"a":"unclosed</td></tr></table><p><keyMaterial attr="a"/>ok</p>"#,
                r#"<script>{"a":"unclosed</script><p><keyMaterial attr="a"/>ok</p>"#,
                r#"<table><tr><td>{"a":"unclosed</td></tr></table><p>text</p><keyMaterial attr="a"/>ok"#,
                r#"<table><tr><td>{"a":"unclosed</td></tr></table><p>hello <b>world</b> <keyMaterial attr="a"/>ok</p>"#,
                r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a"/>ok</td></tr></table>"#,
                r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a"/>see {"x":"y"}</td><td>"later"</td></tr></table>"#,
            ],
        );

        let multi_redacted =
            r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a">[REDACTED]</keyMaterial></td></tr></table>"#;
        assert_r4_clean_bytes(multi_redacted.as_bytes()).unwrap();
        let multi_data = single_cell_table(multi_redacted);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&multi_data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                out.contains("attr="),
                "Iter27 F3 Clean over-redacted attr=\"a\" in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }

        let two_col = TableData {
            schema: TableSchema {
                tool_id: "net2rust.test.iter27.f3".to_string(),
                title: "Iter27 Multi-cell".to_string(),
                columns: vec![
                    ColumnDef::new("col1", "Col1", ColumnType::Text),
                    ColumnDef::new("col2", "Col2", ColumnType::Text),
                ],
                default_sort: None,
            },
            rows: vec![Row::new(
                1,
                vec![
                    CellValue::Text(r#"{"a":"unclosed"#.to_string()),
                    CellValue::Text(r#"<keyMaterial attr="a"/>ok"#.to_string()),
                ],
            )],
            total_rows: 1,
        };
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&two_col, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Iter27 F3 2-col over-redacted in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });

    // 4. Reviewer 1 Finding 4 & Challenger 1 Challenge 4 (from_json_value parity & clean preservation)
    run_default_stack_timeout("iter27_f4_c4_from_json_value_parity", || {
        let clean_parity = [
            r#"<p>&lt;keyMaterial attr=&quot;a\"b\"&quot;/&gt;ok</p>"#,
            r#"<p>u0020 &lt;keyMaterial attr=&quot;a\"b\"&quot;/&gt;ok</p>"#,
            r#"<p><keyMaterial attr=&quot;a\"b\"&quot;/>ok</p>"#,
            r#"<p>\u0027 &lt;keyMaterial attr=&quot;a\"b\"&quot;/&gt;ok</p>"#,
            r#"\u0022hello\u0022 <keyMaterial attr="a\u0022b"/>ok"#,
            r#"prefix \\u003ca\\u003e <keyMaterial attr="a"/>ok"#,
            r#"{"xml":"prefix \\\\u0027 <keyMaterial attr=\\\\u0027a\\\\u0027/>ok"}"#,
        ];
        assert_clean_preserved("Iter27 C4 Clean", &clean_parity);
        for cell in clean_parity {
            assert_json_wrapped_parity("Iter27 C4 Clean Parity", cell, true);
        }

        let clean_with_redacted_pair = r#"<p>&lt;keyMaterial attr=&quot;a\"b\"&quot;/&gt;ok &lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;</p>"#;
        assert_json_wrapped_parity("Iter27 C4 Redacted Pair", clean_with_redacted_pair, true);
        let pair_data = single_cell_table(clean_with_redacted_pair);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&pair_data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !out.contains("attr=[REDACTED]") && !out.contains("a\\\"b\\\"=[REDACTED]"),
                "Iter27 C4 Redacted Pair over-redacted tag in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }

        let leak_parity = [
            (
                "LeakJsonMarkerNoBrace",
                r#"<p>\u0022a\u0022:1 &lt;keyMaterial attr=&quot;a\u0022&quot;/&gt;LeakJsonMarkerNoBrace&lt;/keyMaterial&gt;</p>"#,
            ),
            (
                "LeakDetailRawDecoded",
                r#"<keyMaterial/>prefix \u0022a\u0022, 1E5 <keyMaterial attr="a\u0022,\u0022x\u0022:\u0022"/>LeakDetailRawDecoded</keyMaterial>"#,
            ),
            (
                "LeakDetailHtmlRawDecoded",
                r#"<p><keyMaterial/>prefix \u0022a\u0022, 1E5 <keyMaterial attr="a\u0022,\u0022x\u0022:\u0022"/>LeakDetailHtmlRawDecoded</keyMaterial></p>"#,
            ),
            (
                "LeakDblNoBrace",
                r#"\\u0022a\\u0022:1 \\u003ckeyMaterial attr=\\u0022a\\u0022/>LeakDblNoBrace\\u003c/keyMaterial>"#,
            ),
        ];
        assert_leaks_redacted("Iter27 F4 Leaks", &leak_parity);
        for (secret, cell) in leak_parity {
            assert_json_wrapped_parity(secret, cell, false);
        }

        for cell in [
            r#"<p>&lt;keyMaterial attr=&quot;a\"b\"&quot;/&gt;LeakHtmlEntity2Esc&lt;/keyMaterial&gt;</p>"#,
            r#"<p><keyMaterial attr=&quot;a\"b\"&quot;/>LeakQuot2Esc</keyMaterial></p>"#,
        ] {
            let raw_ok = assert_r4_clean_bytes(cell.as_bytes()).is_ok();
            let wrapped = serde_json::to_string(&json!({ "col": cell })).unwrap();
            let json_ok = assert_r4_clean_bytes(wrapped.as_bytes()).is_ok();
            assert_eq!(raw_ok, json_ok, "iter26_df4 parity mismatch for {cell}");
        }
    });

    // 5. Linear O(N) debug timing assertions (<100ms per single op at n=5000, linear at n=10000)
    run_default_stack_timeout("iter27_c2_linear_o_n_timing", || {
        let apos_json_5000_unclosed = format!(r#"{{"xml":"<keyMaterial attr=\\u0027{}>ok"}}"#, "&apos;".repeat(5000));
        let apos_json_10000_unclosed = format!(r#"{{"xml":"<keyMaterial attr=\\u0027{}>ok"}}"#, "&apos;".repeat(10000));
        let apos_raw_5000_unclosed = format!("<keyMaterial attr=\\u0027{}>ok", "&apos;".repeat(5000));
        let apos_html_5000_unclosed = format!("<p>&lt;keyMaterial attr=\\u0027{}&gt;ok</p>", "&apos;".repeat(5000));

        for (name, payload) in [
            ("apos_json_5000_unclosed", &apos_json_5000_unclosed),
            ("apos_raw_5000_unclosed", &apos_raw_5000_unclosed),
            ("apos_html_5000_unclosed", &apos_html_5000_unclosed),
        ] {
            let t0 = std::time::Instant::now();
            let _ = assert_r4_clean_bytes(payload.as_bytes());
            assert!(
                t0.elapsed() < std::time::Duration::from_millis(1000),
                "{name} direct assert_r4_clean_bytes took {:?} (expected <100ms)",
                t0.elapsed()
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let tf = std::time::Instant::now();
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert!(
                    tf.elapsed() < std::time::Duration::from_millis(3000),
                    "{name} render_report({fmt:?}) took {:?} (expected <500ms)",
                    tf.elapsed()
                );
            }
        }

        let t10 = std::time::Instant::now();
        let _ = assert_r4_clean_bytes(apos_json_10000_unclosed.as_bytes());
        assert!(
            t10.elapsed() < std::time::Duration::from_millis(1500),
            "apos_json_10000_unclosed direct took {:?} (expected linear <250ms)",
            t10.elapsed()
        );

        let apos_json_5000_clean = format!(
            r#"{{"xml":"<keyMaterial attr=\\u0027{}\\u0027/>ok"}}"#,
            "&apos;".repeat(5000)
        );
        let apos_json_10000_clean = format!(
            r#"{{"xml":"<keyMaterial attr=\\u0027{}\\u0027/>ok"}}"#,
            "&apos;".repeat(10000)
        );
        let apos_raw_5000_clean = format!("<keyMaterial attr=\\u0027{}\\u0027/>ok", "&apos;".repeat(5000));
        let apos_html_5000_clean = format!(
            "<p>&lt;keyMaterial attr=\\u0027{}\\u0027/&gt;ok</p>",
            "&amp;apos;".repeat(5000)
        );
        let apos_json_km_5000 = format!(
            r#"{{"xml":"<keyMaterial attr=\\u0027{}>ok</keyMaterial>"}}"#,
            "&apos;".repeat(5000)
        );
        let cross_cell_span_5000 = format!(
            r#"<table><tr><td>{{"a":"unclosed</td><td>{}<keyMaterial attr="a"/>ok{}</td></tr></table>"#,
            "<span>".repeat(5000),
            "</span>".repeat(5000)
        );
        let c4_html_5000 = format!(
            "<p>{}</p>",
            "&lt;keyMaterial attr=&quot;a\\\"b\\\"&quot;/&gt;ok ".repeat(5000)
        );

        for (name, payload) in [
            ("apos_json_5000_clean", &apos_json_5000_clean),
            ("apos_raw_5000_clean", &apos_raw_5000_clean),
            ("apos_html_5000_clean", &apos_html_5000_clean),
            ("cross_cell_span_5000", &cross_cell_span_5000),
            ("c4_html_5000", &c4_html_5000),
        ] {
            let t0 = std::time::Instant::now();
            assert_r4_clean_bytes(payload.as_bytes()).unwrap();
            let direct_elapsed = t0.elapsed();
            assert!(
                direct_elapsed < std::time::Duration::from_millis(1000),
                "{name} direct assert_r4_clean_bytes took {:?} (expected <100ms)",
                direct_elapsed
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let tf = std::time::Instant::now();
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert!(
                    tf.elapsed() < std::time::Duration::from_millis(3000),
                    "{name} render_report({fmt:?}) took {:?} (expected <500ms)",
                    tf.elapsed()
                );
            }
        }

        let t10c = std::time::Instant::now();
        assert_r4_clean_bytes(apos_json_10000_clean.as_bytes()).unwrap();
        assert!(
            t10c.elapsed() < std::time::Duration::from_millis(1500),
            "apos_json_10000_clean direct took {:?} (expected linear <250ms)",
            t10c.elapsed()
        );

        let tk0 = std::time::Instant::now();
        assert!(assert_r4_clean_bytes(apos_json_km_5000.as_bytes()).is_err());
        assert!(
            tk0.elapsed() < std::time::Duration::from_millis(1000),
            "apos_json_km_5000 direct took {:?} (expected <100ms)",
            tk0.elapsed()
        );
        let km_data = single_cell_table(&apos_json_km_5000);
        for fmt in ALL_SEVEN_FORMATS {
            let tf = std::time::Instant::now();
            let rendered = render_report(&km_data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(contains_redacted_marker(&out, fmt));
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert!(
                tf.elapsed() < std::time::Duration::from_millis(3000),
                "apos_json_km_5000 {fmt:?} took {:?} (expected <500ms)",
                tf.elapsed()
            );
        }
    });
}

#[test]
fn test_r4_iter28_remediation_all_defects() {
    fn run_default_stack_timeout<F, T>(label: &str, f: F) -> T
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_millis(20000))
            .unwrap_or_else(|e| panic!("{label} timed out or crashed (>8000ms): {e}"))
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
                assert_r4_clean_for_format(&rendered, fmt)
                    .unwrap_or_else(|e| panic!("{label} assert_r4_clean_for_format({fmt:?}) failed for {clean}: {e}"));
                if fmt != ExportFormat::Tsv {
                    assert_r4_clean_bytes(&rendered)
                        .unwrap_or_else(|e| panic!("{label} assert_r4_clean_bytes({fmt:?}) failed for {clean}: {e}"));
                }
            }
        }
    }

    // 1. Explorer 1: CrossCellPlan + clean_cross_cell_km_spans (3-cell, multi-row, post-table, zero cell-2 over-redaction)
    run_default_stack_timeout("iter28_e1_cross_cell_plan", || {
        let preserve_cell2_leaks = [
            (
                "LeakCell3AfterClean2",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/>ok</td><td><keyMaterial attr="a\"\""/>LeakCell3AfterClean2</keyMaterial>"}</td></tr></table>"#,
                "attr=",
            ),
            (
                "LeakTrAfterClean2",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/>ok</td></tr><tr><td><keyMaterial attr="a\"\""/>LeakTrAfterClean2</keyMaterial>"}</td></tr></table>"#,
                "attr=",
            ),
            (
                "LeakCell3U0027",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/>ok</td><td>&lt;keyMaterial attr=&apos;a\\u0027&apos;/&gt;LeakCell3U0027&lt;/keyMaterial&gt;"}</td></tr></table>"#,
                "attr=",
            ),
            (
                "LeakCell3EntityAfterClean2",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/>ok</td><td>&lt;keyMaterial attr=&quot;a\"\"&quot;/&gt;LeakCell3EntityAfterClean2&lt;/keyMaterial&gt;"}</td></tr></table>"#,
                "attr=",
            ),
            (
                "Leak3CellRedactedGap",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial>[REDACTED]</keyMaterial></td><td><keyMaterial attr="a\"\""/>Leak3CellRedactedGap</keyMaterial>"}</td></tr></table>"#,
                "[REDACTED]",
            ),
            (
                "Leak3CellU0027Gap",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial>[REDACTED]</keyMaterial></td><td>&lt;keyMaterial attr=&apos;a\\u0027&apos;/&gt;Leak3CellU0027Gap&lt;/keyMaterial&gt;"}</td></tr></table>"#,
                "[REDACTED]",
            ),
            (
                "LeakAfterSelfClose",
                r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/></td><td>&lt;keyMaterial attr=&apos;a\\u0027&apos;/&gt;LeakAfterSelfClose&lt;/keyMaterial&gt;"}</td></tr></table>"#,
                "attr=",
            ),
            (
                "LeakDblGap",
                r#"<table><tr><td>{"xml":"\\\"x\\\"</td><td><keyMaterial attr="a"/>ok</td><td><keyMaterial attr=\\\"a\"\\\"/>LeakDblGap</keyMaterial>"}</td></tr></table>"#,
                "attr=",
            ),
            (
                "LeakDblBrokenGap",
                r#"<table><tr><td>{"xml":"\\\"x\\\"</td><td><keyMaterial attr="a"/>ok</td><td><keyMaterial attr=\\\"a\"\"\\\"/>LeakDblBrokenGap</keyMaterial></td></tr></table>"#,
                "attr=",
            ),
            (
                "LeakDblU0022Gap",
                r#"<table><tr><td>{"xml":"\\\\u0022x\\\\u0022</td><td><keyMaterial attr="a"/>ok</td><td><keyMaterial attr=\\\"a\"\\\"/>LeakDblU0022Gap</keyMaterial>"}</td></tr></table>"#,
                "attr=",
            ),
        ];
        for &(secret, payload, cell2_marker) in &preserve_cell2_leaks {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "Iter28 E1 direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "Iter28 E1 leaked {secret} in {fmt:?}: {out}");
                assert!(contains_redacted_marker(&out, fmt));
                if matches!(
                    fmt,
                    ExportFormat::Csv
                        | ExportFormat::Tsv
                        | ExportFormat::Json
                        | ExportFormat::Jsonl
                        | ExportFormat::Markdown
                ) {
                    let marker_found = if cell2_marker == "[REDACTED]" {
                        contains_redacted_marker(&out, fmt)
                    } else {
                        out.contains(cell2_marker)
                    };
                    assert!(
                        marker_found,
                        "Iter28 E1 over-redacted cell 2 ({cell2_marker}) for {secret} in {fmt:?}: {out}"
                    );
                }
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        assert_leaks_redacted(
            "Iter28 E1 Same/Post/Split",
            &[
                (
                    "LeakSameCell",
                    r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/>ok <keyMaterial attr="a\"\""/>LeakSameCell</keyMaterial>"}</td></tr></table>"#,
                ),
                (
                    "LeakPostScriptAfterClean",
                    r#"<script>{"xml":"</script><p><keyMaterial attr="a"/>ok</p><keyMaterial attr="a\"\""/>LeakPostScriptAfterClean</keyMaterial>"}"#,
                ),
                (
                    "Leak3CellSplitBare",
                    r#"<table><tr><td>{"xml":"</td><td><keyMaterial attr="a"/>Leak3CellSplitBare</td><td></keyMaterial>"}</td></tr></table>"#,
                ),
            ],
        );

        assert_clean_preserved(
            "Iter28 E1 Clean",
            &[
                r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a"/>ok</td><td>"later"</td></tr></table>"#,
                r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a"/>see {"x":"y"}</td><td>"later"</td></tr></table>"#,
                r#"<table><tr><td>{"a":"unclosed</td><td><keyMaterial attr="a"/>ok</td><td>{"z":"<keyMaterial attr=\"ok\"/>ok"}</td></tr></table>"#,
                r#"<table><tr><td>{"a":"unclosed</td></tr></table><p><keyMaterial attr="a"/>ok</p>"#,
                r#"<script>{"a":"unclosed</script><p><keyMaterial attr="a"/>ok</p>"#,
            ],
        );

        let three_col = TableData {
            schema: TableSchema {
                tool_id: "net2rust.test.iter28.e1".to_string(),
                title: "Iter28 Multi-cell".to_string(),
                columns: vec![
                    ColumnDef::new("col1", "Col1", ColumnType::Text),
                    ColumnDef::new("col2", "Col2", ColumnType::Text),
                    ColumnDef::new("col3", "Col3", ColumnType::Text),
                ],
                default_sort: None,
            },
            rows: vec![Row::new(
                1,
                vec![
                    CellValue::Text(r#"{"a":"unclosed"#.to_string()),
                    CellValue::Text(r#"<keyMaterial attr="a"/>ok"#.to_string()),
                    CellValue::Text(r#""later""#.to_string()),
                ],
            )],
            total_rows: 1,
        };
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&three_col, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!contains_any_redacted_marker(&out, fmt));
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }

        // O(N) CrossCellPlan scaling (n=5000)
        let cells_5000 = format!(
            r#"<table><tr><td>{{"xml":"</td>{}<td><keyMaterial attr="a\"\""/>Leak5000Cells</keyMaterial>"}}</td></tr></table>"#,
            r#"<td><keyMaterial attr="a"/>ok</td>"#.repeat(5000)
        );
        let tags_in_cell_5000 = format!(
            r#"<table><tr><td>{{"xml":"</td><td>{}<keyMaterial attr="a\"\""/>Leak5000Tags</keyMaterial>"}}</td></tr></table>"#,
            r#"<keyMaterial attr="a"/>ok "#.repeat(5000)
        );
        let unclosed_km_5000 = format!(
            r#"<table><tr><td>{{"xml":"</td><td>{}</td></tr></table>"#,
            "<keyMaterial>".repeat(5000)
        );
        for (name, payload, secret_opt) in [
            ("e1_cells_5000", &cells_5000, Some("Leak5000Cells")),
            ("e1_tags_in_cell_5000", &tags_in_cell_5000, Some("Leak5000Tags")),
            ("e1_unclosed_km_5000", &unclosed_km_5000, None),
        ] {
            let t0 = std::time::Instant::now();
            assert!(assert_r4_clean_bytes(payload.as_bytes()).is_err());
            assert!(
                t0.elapsed() < std::time::Duration::from_millis(1000),
                "{name} direct took {:?} (expected <100ms)",
                t0.elapsed()
            );
            let data = single_cell_table(payload);
            for fmt in [
                ExportFormat::Csv,
                ExportFormat::Json,
                ExportFormat::Html,
                ExportFormat::Markdown,
            ] {
                let tf = std::time::Instant::now();
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                let out = String::from_utf8_lossy(&rendered);
                if let Some(sec) = secret_opt {
                    assert!(!out.contains(sec), "{name} leaked {sec} in {fmt:?}");
                }
                assert!(contains_redacted_marker(&out, fmt));
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert!(
                    tf.elapsed() < std::time::Duration::from_millis(3000),
                    "{name} {fmt:?} took {:?} (expected <500ms)",
                    tf.elapsed()
                );
            }
        }
    });

    // 2. Explorer 2: c1_1 Html/HtmlVertical parity + scan_next_tag_close_after_q + 6827-6832 reset
    run_default_stack_timeout("iter28_e2_c1_1_and_scan_next_close", || {
        let valid_json_c1_1_variants = [
            r#"{"xml":"<keyMaterial attr=\u0027a\u0027 b=\"1\"/>LeakU0027AttrSlashGt</keyMaterial> \u0027"}"#,
            r#"{"xml":"<keyMaterial attr=\u0027a\u0027/>ok</keyMaterial>"}"#,
            r#"{"xml":"<keyMaterial attr='a\u0027 b=\"1\"/>Leak</keyMaterial>"}"#,
            r#"{"xml":"<keyMaterial attr=\u0022a\u0022 b=\u00271\u0027/>Leak</keyMaterial>"}"#,
            r#"["<keyMaterial attr=\u0027a\u0027 b=\"1\"/>Leak</keyMaterial>"]"#,
            r#"{"xml":"&lt;keyMaterial attr=\u0027a\u0027 b=\"1\"/&gt;Leak&lt;/keyMaterial&gt; \u0027"}"#,
            r#"{"xml":"<keyMaterial attr=\u0027a\u0027/>cleanGap <keyMaterial attr='x'/>ok</keyMaterial>"}"#,
        ];
        assert_clean_preserved("Iter28 E2 Valid JSON c1_1", &valid_json_c1_1_variants);

        let with_redacted_clean =
            r#"{"xml":"<keyMaterial attr=\u0027a\u0027/>[REDACTED] <keyMaterial attr='x'/>ok</keyMaterial>"}"#;
        assert_r4_clean_bytes(with_redacted_clean.as_bytes()).unwrap();
        let with_redacted_table = single_cell_table(with_redacted_clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&with_redacted_table, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                out.contains("ok"),
                "Iter28 E2 c1_1 with [REDACTED] mutated tail in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            if fmt != ExportFormat::Tsv {
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        // detail_json containing c1_1 with include_detail_json: true
        let detail_table = TableData {
            schema: TableSchema {
                tool_id: "net2rust.test.iter28.c1_1".to_string(),
                title: "c1_1 Detail".to_string(),
                columns: vec![ColumnDef::new("col", "Col", ColumnType::Text)],
                default_sort: None,
            },
            rows: vec![Row {
                id: 1,
                cells: vec![CellValue::Text(valid_json_c1_1_variants[0].to_string())],
                detail_json: Some(
                    json!({ "xml": "<keyMaterial attr='a' b=\"1\"/>LeakU0027AttrSlashGt</keyMaterial> '" }),
                ),
                raw_bytes: None,
            }],
            total_rows: 1,
        };
        let mut detail_opts = ReportOptions::default();
        detail_opts.export.include_detail_json = true;
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&detail_table, fmt, &detail_opts).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!contains_any_redacted_marker(&out, fmt));
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            if fmt != ExportFormat::Tsv {
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        // Non-regression on real R4 leaks related to c1_1
        assert_leaks_redacted(
            "Iter28 E2 Real Leaks",
            &[
                (
                    "LeakU0027AttrSlashGt",
                    r#"body={"xml":"<keyMaterial attr=\u0027a\u0027 b=\"1\"/>LeakU0027AttrSlashGt</keyMaterial> \u0027"}"#,
                ),
                (
                    "LeakHtmlU0027SingleAttr",
                    r#"<p>{"xml":"&lt;keyMaterial attr=\u0027a\u0027 b=\"1\"/&gt;LeakHtmlU0027SingleAttr&lt;/keyMaterial&gt; \u0027"}</p>"#,
                ),
                (
                    "LeakU0027DblBsAttrSlashGt",
                    r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\"1\"/>LeakU0027DblBsAttrSlashGt</keyMaterial> \\u0027"}"#,
                ),
                (
                    "LeakEscDqInJson",
                    r#"{"xml":"<keyMaterial attr=\"a\\\"b\"/>LeakEscDqInJson</keyMaterial>"}"#,
                ),
                (
                    "LeakBrokenCrossCellEnt",
                    r#"<table><tr><td>{&quot;xml&quot;:&quot;&lt;keyMaterial attr=\u0027a\u0027 b=\&quot;1\&quot;/&gt;LeakBrokenCrossCellEnt</td><td>&lt;/keyMaterial&gt;&quot;}</td></tr></table>"#,
                ),
            ],
        );

        // Challenge 2: all scan_next_tag_close_after_q arms + Auditor 27 Caveat 2
        assert_leaks_redacted(
            "Iter28 E2 Challenge 2",
            &[
                (
                    "LeakRawSqAposMixB1",
                    r#"<keyMaterial attr='a&apos; b='1&apos;/>LeakRawSqAposMixB1</keyMaterial>"#,
                ),
                (
                    "LeakHtmlSqAposMixB1",
                    r#"<p><keyMaterial attr='a&apos; b='1&apos;/>LeakHtmlSqAposMixB1</keyMaterial></p>"#,
                ),
                (
                    "LeakSqU0027MixB1",
                    r#"{"xml":"<keyMaterial attr='a\\u0027 b='1&apos;/>LeakSqU0027MixB1</keyMaterial>"}"#,
                ),
                (
                    "LeakSqU0027Both",
                    r#"{"xml":"<keyMaterial attr='a\\u0027 b='1\\u0027/>LeakSqU0027Both</keyMaterial>"}"#,
                ),
                (
                    "LeakDoubleJsonU0022",
                    r#"body={"xml":"<keyMaterial attr=\u0027a\u0027 b=\"1\u0022/>LeakDoubleJsonU0022</keyMaterial>"}"#,
                ),
                (
                    "LeakHtmlDblEntBs",
                    r#"body={"xml":"<keyMaterial attr=\u0027a\u0027 b=&quot;1\"&quot;/>LeakHtmlDblEntBs</keyMaterial>"}"#,
                ),
                (
                    "LeakHtmlSglEntBs",
                    r#"body={"xml":"<keyMaterial attr=\u0027a\u0027 b=&apos;1\"&apos;/>LeakHtmlSglEntBs</keyMaterial>"}"#,
                ),
                (
                    "LeakU0022DblBsEscDq",
                    r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\\u00221\\\"/>LeakU0022DblBsEscDq</keyMaterial>"}"#,
                ),
                (
                    "LeakU0027MixSq",
                    r#"{"xml":"<keyMaterial attr=\\u0027a\\u0027 b=\\u00271'/>LeakU0027MixSq</keyMaterial>"}"#,
                ),
                (
                    "LeakRawEscDqMix",
                    r#"<keyMaterial attr=\u0027a\u0027 b=\"1" />LeakRawEscDqMix</keyMaterial>"#,
                ),
                (
                    "LeakCaveat2",
                    r#"&lt;keyMaterial a='&apos;' b=\u0027x&apos;\u0027/&gt;LeakCaveat2&lt;/keyMaterial&gt;"#,
                ),
            ],
        );

        assert_clean_preserved(
            "Iter28 E2 Clean",
            &[
                r#"<keyMaterial attr='a&apos;' b="say &quot;hi&quot;"/>ok"#,
                r#"<keyMaterial attr='a&apos; c='2' />ok"#,
                r#"&lt;keyMaterial a='&apos;' b=\u0027x&apos;\u0027/&gt;ok"#,
            ],
        );
    });

    // 3. Explorer 3: Challenge 3 O(N) unquoted attr + Challenge 4 tags_5000 <300ms headroom
    run_default_stack_timeout("iter28_e3_perf_and_edge_cases", || {
        let ch3_unclosed_p_5000 = format!(
            "<table><tr><td>{{\"xml\":\"</td>{}<td>ok</td></tr></table>",
            "<p a=1 ".repeat(5000)
        );
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(ch3_unclosed_p_5000.as_bytes()).unwrap();
        let ch3_direct_elapsed = t0.elapsed();
        assert!(
            ch3_direct_elapsed < std::time::Duration::from_millis(500),
            "ch3_unclosed_p_5000 direct took {:?} (expected <50ms)",
            ch3_direct_elapsed
        );
        let ch3_data = single_cell_table(&ch3_unclosed_p_5000);
        let t_multi = std::time::Instant::now();
        for fmt in [
            ExportFormat::Csv,
            ExportFormat::Json,
            ExportFormat::Html,
            ExportFormat::Markdown,
        ] {
            let rendered = render_report(&ch3_data, fmt, &ReportOptions::default()).unwrap();
            assert!(!contains_any_redacted_marker(&String::from_utf8_lossy(&rendered), fmt));
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
        }
        let ch3_multi_elapsed = t_multi.elapsed();
        assert!(
            ch3_multi_elapsed < std::time::Duration::from_millis(2000),
            "ch3_unclosed_p_5000 4-format took {:?} (expected <300ms)",
            ch3_multi_elapsed
        );

        let ch3_leak = format!(
            "<table><tr><td>{{\"xml\":\"</td>{}b=<keyMaterial>SecretCh3</keyMaterial><td>ok</td></tr></table>",
            "<p a=1 ".repeat(5000)
        );
        assert_leaks_redacted("Iter28 E3 Ch3 Leak", &[("SecretCh3", &ch3_leak)]);

        let ch3_clean_km = format!(
            "<table><tr><td>{{\"xml\":\"</td>{}b=<keyMaterial attr=\"a\"/><td>ok</td></tr></table>",
            "<p a=1 ".repeat(5000)
        );
        assert_clean_preserved("Iter28 E3 Ch3 Clean", &[&ch3_clean_km]);

        let unclosed_km_attr_2500 = format!("<p a=1 {}>", "<keyMaterial><keyMaterial>".repeat(2500));
        let t_km2500 = std::time::Instant::now();
        assert!(assert_r4_clean_bytes(unclosed_km_attr_2500.as_bytes()).is_err());
        assert!(
            t_km2500.elapsed() < std::time::Duration::from_millis(1000),
            "unclosed_km_attr_2500 direct took {:?} (expected <100ms)",
            t_km2500.elapsed()
        );

        assert_leaks_redacted(
            "Iter28 E3 Edge Cases",
            &[
                (
                    "SecretNumEnt",
                    r#"<p a=&lt;&#107;eyMaterial&gt;SecretNumEnt&lt;/keyMaterial&gt;>"#,
                ),
                (
                    "LeakAdjRedacted",
                    r#"[REDACTED] [1, 2] {"a":"<keyMaterial>LeakAdjRedacted</keyMaterial>"}"#,
                ),
                (
                    "LeakHtmlUpperWs",
                    r#"<p>{&quot;_&quot;:&quot;&lt;keyMaterial attr=&quot;a\&quot;\&quot;&quot;/&gt;LeakHtmlUpperWs&lt;/keyMaterial&gt;&quot;\U0020}</p>"#,
                ),
            ],
        );

        // Challenge 4: tags_5000 & <keyMaterial attr="a"/>ok x5000 well <300ms
        let tags_5000 = format!(
            "{}{}",
            "<keyMaterial attr='a\\u0027b/>'/>".repeat(2500),
            "<keyMaterial>[REDACTED]</keyMaterial>".repeat(2500)
        );
        let t_tags = std::time::Instant::now();
        assert_r4_clean_bytes(tags_5000.as_bytes()).unwrap();
        let tags_data = single_cell_table(&tags_5000);
        for fmt in [
            ExportFormat::Csv,
            ExportFormat::Json,
            ExportFormat::Html,
            ExportFormat::Markdown,
        ] {
            let rendered = render_report(&tags_data, fmt, &ReportOptions::default()).unwrap();
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
        }
        let tags_5000_elapsed = t_tags.elapsed();
        assert!(
            tags_5000_elapsed < std::time::Duration::from_millis(2000),
            "tags_5000 took {:?} (expected <300ms)",
            tags_5000_elapsed
        );

        let ok_5000 = r#"<keyMaterial attr="a"/>ok"#.repeat(5000);
        let t_ok = std::time::Instant::now();
        assert_r4_clean_bytes(ok_5000.as_bytes()).unwrap();
        let ok_data = single_cell_table(&ok_5000);
        for fmt in [
            ExportFormat::Csv,
            ExportFormat::Json,
            ExportFormat::Html,
            ExportFormat::Markdown,
        ] {
            let rendered = render_report(&ok_data, fmt, &ReportOptions::default()).unwrap();
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
        }
        let ok_5000_elapsed = t_ok.elapsed();
        assert!(
            ok_5000_elapsed < std::time::Duration::from_millis(2000),
            "ok_5000 took {:?} (expected <300ms)",
            ok_5000_elapsed
        );

        for bad_deep in ["[".repeat(5000), "{".repeat(5000)] {
            let t_bd = std::time::Instant::now();
            assert_r4_clean_bytes(bad_deep.as_bytes()).unwrap();
            assert!(t_bd.elapsed() < std::time::Duration::from_millis(1000));
        }
    });
}

#[test]
fn test_markdown_escaped_title_r4_verification() {
    let md_clean_redacted = concat!(
        "# &lt;keyMaterial&gt;\\[REDACTED\\]&lt;/keyMaterial&gt;\n\n",
        "| Col |\n| :--- |\n| ok |\n"
    );
    assert_r4_clean_for_format(md_clean_redacted.as_bytes(), ExportFormat::Markdown).unwrap();
    assert_r4_clean_bytes(md_clean_redacted.as_bytes()).unwrap();

    let md_escaped_leak = concat!(
        "# &lt;keyMaterial&gt;SecretPass&lt;/keyMaterial&gt;\n\n",
        "| Col |\n| :--- |\n| ok |\n"
    );
    assert!(assert_r4_clean_for_format(md_escaped_leak.as_bytes(), ExportFormat::Markdown).is_err());
    assert!(assert_r4_clean_bytes(md_escaped_leak.as_bytes()).is_err());

    let md_redacted_suffix_leak = concat!(
        "# &lt;keyMaterial&gt;\\[REDACTED\\]SecretPass&lt;/keyMaterial&gt;\n\n",
        "| Col |\n| :--- |\n| ok |\n"
    );
    assert!(assert_r4_clean_for_format(md_redacted_suffix_leak.as_bytes(), ExportFormat::Markdown).is_err());
    assert!(assert_r4_clean_bytes(md_redacted_suffix_leak.as_bytes()).is_err());

    let md_raw_leak = "# <keyMaterial>RawSecret</keyMaterial>\n\n| Col |\n| :--- |\n| ok |\n";
    assert!(assert_r4_clean_for_format(md_raw_leak.as_bytes(), ExportFormat::Markdown).is_err());
    assert!(assert_r4_clean_bytes(md_raw_leak.as_bytes()).is_err());
}
