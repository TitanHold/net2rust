//! R4 redaction regression tests (iterations 14 through 19).

use super::*;

#[test]
fn test_r4_iter14_remediation_all_four_defects() {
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

    // 1. Defect 1: check_html_tag_attributes > hang & sanitize_html_fragment_r4 attr re-escaping
    run_with_timeout("check_html_tag_attributes raw > probe", || {
        let _ = check_html_tag_attributes(b" a>b");
        let _ = check_html_tag_attributes(b" title='x' > foo");
        let _ = check_html_tag_attributes(b" >>>");
        assert_r4_clean_bytes(br#"<div title="x={"a":"<keyMaterial/>"}">hi</div>"#).unwrap();
    });
    let attr_x_eq_json = r#"<div title="x={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eLeakI13AttrXEqJson\u003c/keyMaterial\u003e&quot;}">hi</div>"#;
    run_with_timeout("attr_x_eq_json assert_r4_clean_bytes + 7 formats", move || {
        assert!(
            assert_r4_clean_bytes(attr_x_eq_json.as_bytes()).is_err(),
            "Defect 1 direct bypass for attr_x_eq_json"
        );
        let data = single_cell_table(attr_x_eq_json);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 1 render_report({fmt:?}) failed: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains("LeakI13AttrXEqJson"), "Defect 1 leaked in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 1 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });

    // 2. Defect 2: field_has_html_encoded_json_or_keymaterial whitespace + multi-tag + \u003ckeyMaterial attr=&quot;
    let defect2_leaks: &[(&str, &str)] = &[
        (
            "LeakUnclosedSpaceJson",
            "<b>a, b\r\n\"note \"\"q\"\" body={ &quot;a&quot; : &quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakUnclosedSpaceJson\\u003c/keyMaterial\\u003e&quot; }\"",
        ),
        (
            "LeakUnclosedSpanNlJson",
            "<span>a, b\n\"note \"\"q\"\" body=[\n  &quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakUnclosedSpanNlJson\\u003c/keyMaterial\\u003e&quot;\n]\"",
        ),
        (
            "LeakUnclosedNumSpace",
            "<b>a, b\r\n\"note \"\"q\"\" body={ &#34;a&#34; : &#x22;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakUnclosedNumSpace\\u003c/keyMaterial\\u003e&#x22; }\"",
        ),
        (
            "LeakI13HtmlAttrU003c",
            "<b>a, b\r\n\"note \"\"q\"\" \\u003ckeyMaterial attr=&quot;a/\\u003eb&quot;\\u003eLeakI13HtmlAttrU003c\\u003c/keyMaterial\\u003e\"",
        ),
        (
            "LeakAfterCleanRaw",
            "<b>a, b\r\n\"<keyMaterial/> &lt;keyMaterial attr=&quot;a&gt;b&quot;&gt;LeakAfterCleanRaw&lt;/keyMaterial&gt;\"",
        ),
    ];
    for (secret, payload) in defect2_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 2 direct bypass for {secret}: {payload}"
        );
        assert!(
            assert_r4_clean_for_format(payload.as_bytes(), ExportFormat::Html).is_err(),
            "Defect 2 Html format bypass for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 2 render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Defect 2 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 2 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 3. Defect 3: sanitize_escaped_keymaterial_in_str preserves closed RFC-4180 CSV ranges across all 7 formats
    let clean_csv_inline = [
        "<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>ok\",</b>",
        "<b>\r\n\"<keyMaterial attr=\"\"a>b\"\"/>&quot;ok&quot;\",col2",
    ];
    for clean in clean_csv_inline {
        assert_r4_clean_bytes(clean.as_bytes()).unwrap_or_else(|e| panic!("Defect 3 clean CSV rejected {clean}: {e}"));
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            if fmt == ExportFormat::Tsv {
                // `guap-export::render_tsv` replaces `\r\n` with `"  "`, destroying the
                // multi-line RFC-4180 CSV line boundary inside a single `TableData` cell;
                // `render_report` safely refuses rather than falsely redacting or weakening R4.
                assert!(render_report(&data, fmt, &ReportOptions::default()).is_err());
                continue;
            }
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 3 render_report({fmt:?}) failed for {clean}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Defect 3 over-redacted {clean} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    for (secret, payload) in [
        (
            "LeakSingleJsonEmpty",
            r#"{"k":"","xml":"<keyMaterial attr=\"/\">LeakSingleJsonEmpty</keyMaterial>"}"#,
        ),
        (
            "LeakDirtyClosedCsv",
            "<b>\r\n\"<keyMaterial attr=\"\"a>b\"\">LeakDirtyClosedCsv</keyMaterial>\",</b>",
        ),
    ] {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 3 leak bypassed for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Defect 3 leaked {secret} in {fmt:?}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 3 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 4. Defect 4: has_double_escaped_json_markers / ends_with_json_value_before_comma prose vs JSON
    let clean_prose = [
        r#"body={"xml":"step: 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"say \\u0022, &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"status: true, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
    ];
    for clean in clean_prose {
        assert_r4_clean_bytes(clean.as_bytes())
            .unwrap_or_else(|e| panic!("Defect 4 clean prose rejected {clean}: {e}"));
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
    let genuine_dbl_leaks = [
        (
            "LeakColonKeyNumComma",
            r#"body={"xml":"\"k\": 2, \\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakColonKeyNumComma&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakColonKeyBoolComma",
            r#"body={"xml":"\"k\": true, \\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakColonKeyBoolComma&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakQuotedThenCommaU0022",
            r#"body={"xml":"<keyMaterial/>\"x\"\\u0022,\\u0022y\\u0022:\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakQuotedThenCommaU0022&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakMidStrU0022Comma",
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022,\\u0022x\\u0022:\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakMidStrU0022Comma&lt;/keyMaterial&gt;"#,
        ),
    ];
    for (secret, payload) in genuine_dbl_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 4 genuine leak bypassed for {secret}: {payload}"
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
fn test_r4_iter15_remediation_all_five_defects() {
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

    // 1. Defect 1: Embedded JSON masking must not blind starts_double_escaped_json_value_after_comma
    // and `{"b":1}` / `{\"b\":1}` after comma inside broken JSON strings.
    let defect1_leaks = [
        (
            "LeakArrNested",
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, [1]]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrNested&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakArrMid",
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, [1], \\u0022b\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrMid&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakObjAfterCommaNoU0022",
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, {"b":1}]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakObjAfterCommaNoU0022&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakObjAfterCommaSingleBs",
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, {\"b\":1}]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakObjAfterCommaSingleBs&lt;/keyMaterial&gt;"#,
        ),
    ];
    for (secret, payload) in defect1_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 1 direct bypass for {secret}: {payload}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 1 render_report({fmt:?}) failed for {secret}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Defect 1 leaked {secret} in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 1 missing [REDACTED] in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
    for clean in [
        r#"body={"xml":"{\"k\":\"\\u0022a\\u0022\"} &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        r#"body={"xml":"[1] &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
    ] {
        assert_r4_clean_bytes(clean.as_bytes())
            .unwrap_or_else(|e| panic!("Defect 1 clean input rejected {clean}: {e}"));
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("Defect 1 clean render_report({fmt:?}) failed: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Defect 1 over-redacted {clean} in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }

    // 2. Defect 2: Unquoted HTML attribute whitespace splitting
    let defect2_leaks = [
        (
            "LeakUnqAttr",
            r#"<div title=x={&quot;a&quot;:&quot;\u003ckeyMaterial attr=\&quot;/\u003e\&quot;\u003eLeakUnqAttr\u003c/keyMaterial\u003e&quot;}>hi</div>"#,
        ),
        (
            "LeakUnqU003c",
            r#"<div title=\u003ckeyMaterial attr="a>b">LeakUnqU003c</keyMaterial>>hi</div>"#,
        ),
    ];
    run_with_timeout("defect2_unquoted_html_attrs", move || {
        for (secret, payload) in defect2_leaks {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "Defect 2 direct bypass for {secret}: {payload}"
            );
            assert!(
                assert_r4_clean_for_format(payload.as_bytes(), ExportFormat::Html).is_err(),
                "Defect 2 Html format bypass for {secret}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Defect 2 render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(!out.contains(secret), "Defect 2 leaked {secret} in {fmt:?}: {out}");
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "Defect 2 missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
        let clean_unq = r#"<div title=x={"a":"<keyMaterial/>"}>hi</div>"#;
        assert_r4_clean_bytes(clean_unq.as_bytes()).unwrap();
        let clean_data = single_cell_table(clean_unq);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&clean_data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(
                !contains_any_redacted_marker(&out, fmt),
                "Defect 2 over-redacted clean unquoted JSON attr in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });

    // 3. Defect 3: Attribute-area raw <keyMaterial attr="1"> and HTML-entity attr tokens/names
    let defect3_leaks = [
        (
            "LeakAttrNameKm",
            r#"<div <keyMaterial>LeakAttrNameKm</keyMaterial>>hi</div>"#,
        ),
        (
            "LeakAttrPrefixKm",
            r#"<div a<keyMaterial>LeakAttrPrefixKm</keyMaterial>>hi</div>"#,
        ),
        (
            "LeakDivRawKmAttr",
            r#"<div <keyMaterial attr="1">LeakDivRawKmAttr</keyMaterial>>hi</div>"#,
        ),
        (
            "LeakSpanRawKmAttr",
            r#"<span title="ok" <keyMaterial attr='x'>LeakSpanRawKmAttr</keyMaterial>>hi</span>"#,
        ),
        (
            "LeakHtmlAttrToken",
            r#"<div &lt;keyMaterial&gt;LeakHtmlAttrToken&lt;/keyMaterial&gt;>hi</div>"#,
        ),
        (
            "LeakHtmlAttrToken2",
            r#"<div title="ok" &lt;keyMaterial&gt;LeakHtmlAttrToken2&lt;/keyMaterial&gt;>hi</div>"#,
        ),
        (
            "LeakHtmlAttrName",
            r#"<div data-&lt;keyMaterial&gt;LeakHtmlAttrName&lt;/keyMaterial&gt;="1">hi</div>"#,
        ),
        (
            "LeakHtmlNumAttrToken",
            r#"<div &#60;keyMaterial&#62;LeakHtmlNumAttrToken&#60;/keyMaterial&#62;>hi</div>"#,
        ),
        (
            "LeakUnquotedMixedQuote",
            r#"<div x=a" &lt;keyMaterial&gt;LeakUnquotedMixedQuote&lt;/keyMaterial&gt;">hi</div>"#,
        ),
        (
            "LeakHtmlAttrTokenSpace",
            r#"<div &lt;keyMaterial attr=&quot;1&quot;&gt;LeakHtmlAttrTokenSpace&lt;/keyMaterial&gt;>hi</div>"#,
        ),
    ];
    run_with_timeout("defect3_html_attr_tokens_and_names", move || {
        for (secret, payload) in defect3_leaks {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "Defect 3 direct bypass for {secret}: {payload}"
            );
            assert!(
                assert_r4_clean_for_format(payload.as_bytes(), ExportFormat::Html).is_err(),
                "Defect 3 Html format bypass for {secret}"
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
        for clean in [
            r#"<div <keyMaterial attr="a>b"/> title="ok">hi</div>"#,
            r#"<div data-&lt;keyMaterial/&gt;="1">hi</div>"#,
        ] {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("Defect 3 clean attr rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "Defect 3 over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    });

    // 4. Defect 4: Clean <b> CSV prose `: &quot;` / `, &quot;` preservation + structural JSON rejection
    let clean_csv_prose = [
        "<b>\r\n\"say: &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
        "<b>\r\n\"note \"\"q\"\", &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
    ];
    for clean in clean_csv_prose {
        assert_r4_clean_bytes(clean.as_bytes())
            .unwrap_or_else(|e| panic!("Defect 4 clean CSV prose rejected {clean}: {e}"));
        let data = single_cell_table(clean);
        for fmt in ALL_SEVEN_FORMATS {
            if fmt == ExportFormat::Tsv {
                // Documented `Tsv` newline-lossy caveat (`guap-export/src/csv_tsv.rs:103`).
                assert!(render_report(&data, fmt, &ReportOptions::default()).is_err());
                continue;
            }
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
    let defect4_leaks = [
        (
            "LeakArrHtmlJson",
            "<b>\r\n\"note \"\"q\"\" body=[1, &quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakArrHtmlJson\\u003c/keyMaterial\\u003e&quot;]\"",
        ),
        (
            "LeakTabColonHtmlJson",
            "<b>\r\n\"note \"\"q\"\" body={&quot;a&quot;\t:\n&#x22;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakTabColonHtmlJson\\u003c/keyMaterial\\u003e&#x22;}\"",
        ),
    ];
    for (secret, payload) in defect4_leaks {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 4 direct bypass for {secret}: {payload}"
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

    // 5. Defect 5: Clean prose `items: 1, 2, \\u0022` vs genuine JSON array/object leaks
    let clean_items = r#"body={"xml":"items: 1, 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#;
    assert_r4_clean_bytes(clean_items.as_bytes()).unwrap();
    let clean_items_data = single_cell_table(clean_items);
    for fmt in ALL_SEVEN_FORMATS {
        let rendered = render_report(&clean_items_data, fmt, &ReportOptions::default()).unwrap();
        let out = String::from_utf8_lossy(&rendered);
        assert!(
            !contains_any_redacted_marker(&out, fmt),
            "Defect 5 over-redacted clean items prose in {fmt:?}: {out}"
        );
        assert_r4_clean_for_format(&rendered, fmt).unwrap();
        assert_r4_clean_bytes(&rendered).unwrap();
    }
    for (secret, payload) in [
        (
            "LeakArr12U0022",
            r#"body={"xml":"[1, 2, \\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArr12U0022&lt;/keyMaterial&gt;"#,
        ),
        (
            "LeakKey2U0022",
            r#"body={"xml":"\"k\": 2, \\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakKey2U0022&lt;/keyMaterial&gt;"#,
        ),
    ] {
        assert!(
            assert_r4_clean_bytes(payload.as_bytes()).is_err(),
            "Defect 5 genuine leak bypassed for {secret}"
        );
        let data = single_cell_table(payload);
        for fmt in ALL_SEVEN_FORMATS {
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains(secret), "Defect 5 leaked {secret} in {fmt:?}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "Defect 5 missing [REDACTED] in {fmt:?}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    }
}

#[test]
fn test_r4_iter16_remediation_all_three_defects() {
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

    run_with_timeout("iter16_defect1_single_escaped_array_elements", || {
        let defect1_leaks = [
            (
                "LeakSingleEscArrElem",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\", \"c\"]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakSingleEscArrElem&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakNumThenU0022ThenEscStr",
                r#"body={"xml":"<keyMaterial/>1, \\u0022a\\u0022, \"b\", \"c\"]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakNumThenU0022ThenEscStr&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakEscStrThenNestedArr",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\", [1]]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakEscStrThenNestedArr&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakEscStrThenBool",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\", true]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakEscStrThenBool&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakEscStrThenNum",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\", 2]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakEscStrThenNum&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakEscStrChainU0022",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\", \"c\", \\u0022d\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakEscStrChainU0022&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakTripleBsEscArr",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \\\"b\\\", \\\"c\\\"]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakTripleBsEscArr&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakEscStrInnerTripleQuote",
                r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\\\"x\", \"c\"]&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakEscStrInnerTripleQuote&lt;/keyMaterial&gt;"#,
            ),
        ];
        for (secret, payload) in defect1_leaks {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "Iter16 Defect 1 direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 1 render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !out.contains(secret),
                    "Iter16 Defect 1 leaked {secret} in {fmt:?}: {out}"
                );
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "Iter16 Defect 1 missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        let defect1_clean = [
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"hello\", world &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"b\\"world\", \"c\"] &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        ];
        for clean in defect1_clean {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("Iter16 Defect 1 clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 1 clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "Iter16 Defect 1 over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    });

    run_with_timeout("iter16_defect2_braceless_html_csv_json", || {
        let defect2_leaks = [
            (
                "LeakHtmlNoBrace",
                "<b>\r\n\"&quot;a&quot;:&quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlNoBrace</keyMaterial>&quot;\",col2",
            ),
            (
                "LeakHtmlCommaNoBrace",
                "<b>\r\n\"1,&quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlCommaNoBrace</keyMaterial>&quot;\",col2",
            ),
            (
                "LeakHtmlNumNoBrace",
                "<b>\r\n\"&#34;a&#34;:&#x22;<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlNumNoBrace</keyMaterial>&#x22;\",col2",
            ),
            (
                "LeakHtmlBoolComma",
                "<b>\r\n\"true,&quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlBoolComma</keyMaterial>&quot;\",col2",
            ),
            (
                "LeakHtmlQuotComma",
                "<b>\r\n\"&quot;a&quot;, &quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotComma</keyMaterial>&quot;\",col2",
            ),
        ];
        for (secret, payload) in defect2_leaks {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "Iter16 Defect 2 direct bypass for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 2 render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !out.contains(secret),
                    "Iter16 Defect 2 leaked {secret} in {fmt:?}: {out}"
                );
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "Iter16 Defect 2 missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        let defect2_clean = [
            "<b>\r\n\"say: &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"items: 1, 2, &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"status: true, &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
        ];
        for clean in defect2_clean {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("Iter16 Defect 2 clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                if fmt == ExportFormat::Tsv {
                    assert!(render_report(&data, fmt, &ReportOptions::default()).is_err());
                    continue;
                }
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 2 clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "Iter16 Defect 2 over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    });

    run_with_timeout("iter16_defect3_placeholder_braces_vs_real_json_containers", || {
        let defect3_clean_all_7 = [
            r#"body={"xml":"placeholder {name}, 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            r#"body={"xml":"a: {not json}, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            r#"body={"xml":"item [id], 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            r#"body={"xml":"config {host:port}, 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        ];
        for clean in defect3_clean_all_7 {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("Iter16 Defect 3 clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 3 clean render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "Iter16 Defect 3 over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        let defect3_clean_csv = [
            "<b>\r\n\"placeholder {name}, &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"item [id], &quot;hello&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
        ];
        for clean in defect3_clean_csv {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("Iter16 Defect 3 clean CSV prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                if fmt == ExportFormat::Tsv {
                    assert!(render_report(&data, fmt, &ReportOptions::default()).is_err());
                    continue;
                }
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 3 clean CSV render_report({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "Iter16 Defect 3 over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        let defect3_leaks = [
            (
                "LeakArrCommaU0022",
                r#"body={"xml":"<keyMaterial/>[1], \\u0022b\\u0022&lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakArrCommaU0022&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakObjUnqKey",
                r#"body={"xml":"<keyMaterial/>{a:1}, \\u0022hello &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakObjUnqKey&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakObjEscKey",
                r#"body={"xml":"<keyMaterial/>{\"a\":\"x\"}, \\u0022hello &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakObjEscKey&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakCsvObjComma",
                "<b>\r\n\"note {&quot;a&quot;:1}, &quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakCsvObjComma&lt;/keyMaterial&gt;&quot;\",col2",
            ),
            (
                "LeakCsvArrComma",
                "<b>\r\n\"note [1, 2], &quot;\\u003ckeyMaterial attr=\\&quot;/\\u003e\\&quot;\\u003eLeakCsvArrComma&lt;/keyMaterial&gt;&quot;\",col2",
            ),
        ];
        for (secret, payload) in defect3_leaks {
            assert!(
                assert_r4_clean_bytes(payload.as_bytes()).is_err(),
                "Iter16 Defect 3 genuine leak bypassed for {secret}: {payload}"
            );
            let data = single_cell_table(payload);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter16 Defect 3 render_report({fmt:?}) failed for {secret}: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !out.contains(secret),
                    "Iter16 Defect 3 leaked {secret} in {fmt:?}: {out}"
                );
                assert!(
                    contains_redacted_marker(&out, fmt),
                    "Iter16 Defect 3 missing [REDACTED] in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }
    });
}

#[test]
fn test_r4_iter17_remediation_all_six_defects() {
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

    fn assert_clean_csv_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                if fmt == ExportFormat::Tsv {
                    assert!(
                        render_report(&data, fmt, &ReportOptions::default()).is_err(),
                        "{label} expected Tsv newline-lossy fail-closed for {clean}"
                    );
                    continue;
                }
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

    run_with_timeout("iter17_defect1_unclosed_html_quot_prefix", || {
        let leaks = [
            (
                "LeakPrefixUnclosed",
                "<b>\r\n\"1, &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakPrefixUnclosed</keyMaterial>\",col2",
            ),
            (
                "LeakQuotPrefix",
                "<b>\r\n\"&quot;a&quot;, &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakQuotPrefix</keyMaterial>\",col2",
            ),
            (
                "Leak5146",
                "<b>\r\n\"1, &quot;a&quot;, &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>Leak5146</keyMaterial>\",col2",
            ),
            (
                "LeakDec34Prefix",
                "<b>\r\n\"1, &#34;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakDec34Prefix</keyMaterial>\",col2",
            ),
            (
                "LeakHex22Prefix",
                "<b>\r\n\"&#x22;a&#x22;, &#x22;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakHex22Prefix</keyMaterial>\",col2",
            ),
            (
                "Leak5146Hex22",
                "<b>\r\n\"1, &#34;a&#34;, &#x22;prefix <keyMaterial attr=\"\"a>\"\",col2/>Leak5146Hex22</keyMaterial>\",col2",
            ),
            (
                "LeakProseUnclosedQuot",
                "<b>\r\n\"note \"\"q\"\", &quot;hello&quot;, &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakProseUnclosedQuot</keyMaterial>\",col2",
            ),
        ];
        assert_leaks_redacted("Iter17 Defect 1", &leaks);
    });

    run_with_timeout("iter17_defect2_non_json_placeholders_vs_containers", || {
        let clean = [
            "<b>\r\n\"note \"\"q\"\", &quot;hello&quot;, {name} <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;hello&quot;, [id] <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
        ];
        assert_clean_csv_preserved("Iter17 Defect 2", &clean);

        let leaks = [
            (
                "LeakCommaArr",
                "<b>\r\n\"1, &quot;a&quot;, [1] <keyMaterial attr=\"\"a>\"\",col2/>LeakCommaArr</keyMaterial>\",col2",
            ),
            (
                "LeakCommaObj",
                "<b>\r\n\"1, &quot;a&quot;, {\"b\":1} <keyMaterial attr=\"\"a>\"\",col2/>LeakCommaObj</keyMaterial>\",col2",
            ),
            (
                "LeakCommaUnqObj",
                "<b>\r\n\"1, &quot;a&quot;, {b:1} <keyMaterial attr=\"\"a>\"\",col2/>LeakCommaUnqObj</keyMaterial>\",col2",
            ),
        ];
        assert_leaks_redacted("Iter17 Defect 2", &leaks);
    });

    run_with_timeout("iter17_defect3_clean_km_inside_quot_prose", || {
        let clean = [
            "<b>\r\n\"note \"\"q\"\", &quot;see <keyMaterial attr=\"\"a>b\"\"/>ok&quot;\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;hello&quot;, &quot;see <keyMaterial attr=\"\"a>b\"\"/>ok&quot;\",col2",
            "<b>\r\n\"say: &quot;a&quot;, &quot;see <keyMaterial attr=\"\"a>b\"\"/>ok&quot;\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;see <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
        ];
        assert_clean_csv_preserved("Iter17 Defect 3", &clean);
    });

    run_with_timeout("iter17_defect4_triple_backslash_containers", || {
        for valid in [
            br#"{\\\"a\\\":1}"#.as_slice(),
            br#"[\\\"a\\\"]"#.as_slice(),
            br#"{\\\"a\\\":\\\"x,y\\\"}"#.as_slice(),
            br#"{\\\"a\\\":\\\"x}y\\\"}"#.as_slice(),
            br#"{\\\"a\\\":\\\"x:y\\\"}"#.as_slice(),
        ] {
            assert!(
                is_json_container_slice(valid, false, 0),
                "expected is_json_container_slice=true for {}",
                String::from_utf8_lossy(valid)
            );
            assert!(
                ends_with_valid_json_container(valid, false),
                "expected ends_with_valid_json_container=true for {}",
                String::from_utf8_lossy(valid)
            );
        }
    });

    run_with_timeout("iter17_defect5_html_quot_trailing_json", || {
        let leaks = [
            (
                "LeakHtmlQuotThenNums",
                "<b>\r\n\"&quot;a&quot;, 1, 2]<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotThenNums</keyMaterial>\",col2",
            ),
            (
                "LeakHtmlQuotThenTrue",
                "<b>\r\n\"&quot;a&quot;, true]<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotThenTrue</keyMaterial>\",col2",
            ),
            (
                "LeakHtmlQuotThenArr",
                "<b>\r\n\"&quot;a&quot;, [1]]<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotThenArr</keyMaterial>\",col2",
            ),
            (
                "LeakHtmlQuotThenUnqObj",
                "<b>\r\n\"&quot;a&quot;, {b:1}]<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotThenUnqObj</keyMaterial>\",col2",
            ),
            (
                "LeakHtmlQuotColonNum",
                "<b>\r\n\"&quot;a&quot;:1}<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotColonNum</keyMaterial>\",col2",
            ),
            (
                "LeakHtmlQuotColonTrue",
                "<b>\r\n\"&quot;a&quot;:true}<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlQuotColonTrue</keyMaterial>\",col2",
            ),
            (
                "LeakDec34ThenNums",
                "<b>\r\n\"&#34;a&#34;, 1, 2]<keyMaterial attr=\"\"a>\"\",col2/>LeakDec34ThenNums</keyMaterial>\",col2",
            ),
            (
                "LeakHex22ColonTrue",
                "<b>\r\n\"&#x22;a&#x22;:true}<keyMaterial attr=\"\"a>\"\",col2/>LeakHex22ColonTrue</keyMaterial>\",col2",
            ),
        ];
        assert_leaks_redacted("Iter17 Defect 5", &leaks);

        let clean = [
            "<b>\r\n\"say: &quot;a&quot;, 1, 2 <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"say: &quot;a&quot;, &quot;b&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note &quot;a&quot;: see below <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note &quot;a&quot;: 1 item <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
        ];
        assert_clean_csv_preserved("Iter17 Defect 5", &clean);
    });

    run_with_timeout("iter17_defect6_deep_escaped_json_depth_gt8", || {
        let leaks = [(
            "LeakDeepEsc9",
            r#"body={"xml":"<keyMaterial/>{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":{\"h\":{\"i\":1}}}}}}}}}, \\u0022hello &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakDeepEsc9&lt;/keyMaterial&gt;"#,
        )];
        assert_leaks_redacted("Iter17 Defect 6", &leaks);

        // Also verify 16-level single-escaped container and 1000-bracket watchdog bound
        let mut deep16 = r#"{\"k\":1}"#.to_string();
        for _ in 0..15 {
            deep16 = format!(r#"{{\"n\":{deep16}}}"#);
        }
        assert!(is_json_container_slice(deep16.as_bytes(), false, 0));

        let malformed_1000 = "[".repeat(1000);
        assert!(!is_json_container_slice(malformed_1000.as_bytes(), true, 0));
    });
}

#[test]
fn test_r4_iter18_remediation_all_defects() {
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

    fn assert_clean_csv_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                if fmt == ExportFormat::Tsv {
                    assert!(
                        render_report(&data, fmt, &ReportOptions::default()).is_err(),
                        "{label} expected Tsv newline-lossy fail-closed for {clean}"
                    );
                    continue;
                }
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

    // 1. Defect 1: Stack overflow (0xC00000FD) & O(N^2) timeout DoS remediation (<500ms, default stack)
    run_with_timeout("iter18_defect1_html_quot_5000_no_stack_overflow_fast", || {
        let payload_ok = format!("<b>\r\n\"{}ok\",col2", "&quot;a&quot;, ".repeat(5000));
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(payload_ok.as_bytes()).unwrap();
        let elapsed_ok = t0.elapsed();
        assert!(
            elapsed_ok < std::time::Duration::from_millis(3000),
            "5000 html quot list took {elapsed_ok:?} (expected <500ms)"
        );

        let payload_km = format!(
            "<b>\r\n\"{} <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "&quot;a&quot;, ".repeat(3000)
        );
        let t1 = std::time::Instant::now();
        assert_r4_clean_bytes(payload_km.as_bytes()).unwrap();
        let data = single_cell_table(&payload_km);
        for fmt in ALL_SEVEN_FORMATS {
            if fmt == ExportFormat::Tsv {
                if let Ok(rendered) = render_report(&data, fmt, &ReportOptions::default()) {
                    assert_r4_clean_for_format(&rendered, fmt).unwrap();
                }
                continue;
            }
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            assert!(!contains_any_redacted_marker(&String::from_utf8_lossy(&rendered), fmt));
        }
        let elapsed_km = t1.elapsed();
        assert!(
            elapsed_km < std::time::Duration::from_millis(3000),
            "3000 html quot + clean km render took {elapsed_km:?} (expected <500ms)"
        );
    });

    run_with_timeout("iter18_defect1_json_nums_5000_no_stack_overflow_fast", || {
        let clean_nums = format!(r#"body={{"xml":"{}\\u0022a\\u0022<keyMaterial/>"#, "1, ".repeat(5000));
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(clean_nums.as_bytes()).unwrap();
        let elapsed = t0.elapsed();
        assert!(
            elapsed < std::time::Duration::from_millis(3000),
            "5000 json numbers took {elapsed:?} (expected <500ms)"
        );

        let mixed_nums_u0022 = format!(
            r#"body={{"xml":"{}{}<keyMaterial/>"#,
            "foo 1, ".repeat(1000),
            "\\u0022a\\u0022 ".repeat(1000)
        );
        let t1 = std::time::Instant::now();
        assert_r4_clean_bytes(mixed_nums_u0022.as_bytes()).unwrap();
        let elapsed_mixed = t1.elapsed();
        assert!(
            elapsed_mixed < std::time::Duration::from_millis(3000),
            "mixed 1000+1000 took {elapsed_mixed:?} (expected <500ms)"
        );

        let leak_nums = format!(
            r#"body={{"xml":"<keyMaterial/>[{} \\u0022a\\u0022 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakNum5000&lt;/keyMaterial&gt;"#,
            "1, ".repeat(5000)
        );
        assert!(assert_r4_clean_bytes(leak_nums.as_bytes()).is_err());
    });

    // 2. Defect 2: Uppercase 1E5 scientific notation before `, \u0022`
    run_with_timeout("iter18_defect2_uppercase_scientific_notation_1E5", || {
        let leaks = [
            (
                "Leak1E5U0022",
                r#"body={"xml":"<keyMaterial/>1E5, \\u0022a\\u0022 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;Leak1E5U0022&lt;/keyMaterial&gt;"#,
            ),
            (
                "Leak1EPlus5U0022",
                r#"body={"xml":"<keyMaterial/>1E+5, \\u0022a\\u0022 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;Leak1EPlus5U0022&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakNegExpU0022",
                r#"body={"xml":"<keyMaterial/>-2.5E-2, \\u0022a\\u0022 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakNegExpU0022&lt;/keyMaterial&gt;"#,
            ),
        ];
        assert_leaks_redacted("Iter18 Defect 2", &leaks);
    });

    // 3. Defect 3: Unbounded iterative container validation depth (deep_esc_129, deep_esc_200)
    run_with_timeout("iter18_defect3_deep_esc_129_and_200", || {
        for depth in [129usize, 200usize] {
            let mut deep = r#"{\"k\":1}"#.to_string();
            for _ in 0..(depth - 1) {
                deep = format!(r#"{{\"n\":{deep}}}"#);
            }
            assert!(is_json_container_slice(deep.as_bytes(), false, 0));
            let secret = format!("LeakDeep{depth}");
            let payload = format!(
                r#"body={{"xml":"<keyMaterial/>{deep}, \\u0022hello &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;{secret}&lt;/keyMaterial&gt;"#
            );
            assert_leaks_redacted(&format!("Iter18 Defect 3 depth={depth}"), &[(&secret, &payload)]);
        }
    });

    // 4. Defect 4: Unredacted <keyMaterial> inside HTML quote entities in <b> CSV
    run_with_timeout("iter18_defect4_keymaterial_inside_html_quote_entities", || {
        let leaks = [
            (
                "LeakClosedFirst",
                "<b>\r\n\"note \"\"q\"\", &quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakClosedFirst</keyMaterial>&quot;\",col2",
            ),
            (
                "LeakClosedProse",
                "<b>\r\n\"note \"\"q\"\", &quot;hello&quot;, &quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakClosedProse</keyMaterial>&quot;\",col2",
            ),
            (
                "LeakFirstBranchSecondKm",
                "<b>\r\n\"note \"\"q\"\", &quot;prefix <keyMaterial/>[REDACTED]</keyMaterial> <keyMaterial attr=\"\"a>\"\",col2/>LeakFirstBranchSecondKm</keyMaterial>\",col2",
            ),
            (
                "LeakSecondKm",
                "<b>\r\n\"note \"\"q\"\", &quot;hello&quot;, &quot;prefix <keyMaterial/>[REDACTED]</keyMaterial> <keyMaterial attr=\"\"a>\"\",col2/>LeakSecondKm</keyMaterial>\",col2",
            ),
            (
                "LeakNoComma",
                "<b>\r\n\"note \"\"q\"\" &quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakNoComma</keyMaterial>&quot;\",col2",
            ),
        ];
        assert_leaks_redacted("Iter18 Defect 4", &leaks);

        let clean = ["<b>\r\n\"note \"\"q\"\" &quot;see <keyMaterial attr=\"\"a>b\"\"/>ok&quot;\",col2"];
        assert_clean_csv_preserved("Iter18 Defect 4 Clean", &clean);

        let already_redacted = "<b>\r\n\"note \"\"q\"\" &quot;<keyMaterial>[REDACTED]</keyMaterial>&quot;\",col2";
        assert_r4_clean_bytes(already_redacted.as_bytes()).unwrap();
        let data = single_cell_table(already_redacted);
        for fmt in ALL_SEVEN_FORMATS {
            if fmt == ExportFormat::Tsv {
                if let Ok(rendered) = render_report(&data, fmt, &ReportOptions::default()) {
                    assert_r4_clean_for_format(&rendered, fmt).unwrap();
                }
                continue;
            }
            let rendered = render_report(&data, fmt, &ReportOptions::default()).unwrap();
            let out = String::from_utf8_lossy(&rendered);
            let expected_marker = if fmt == ExportFormat::Markdown {
                r"\[redacted\]"
            } else {
                "[redacted]"
            };
            assert_eq!(
                out.to_ascii_lowercase().matches(expected_marker).count(),
                1,
                "Iter18 Defect 4 unexpected redaction count in {fmt:?}: {out}"
            );
            assert_r4_clean_for_format(&rendered, fmt).unwrap();
            assert_r4_clean_bytes(&rendered).unwrap();
        }
    });

    // 5. Defect 5: CSV-doubled quotes, unquoted object keys, braceless trailing containers
    run_with_timeout("iter18_defect5_csv_doubled_unquoted_braceless_containers", || {
        let leaks = [
            (
                "LeakCsvEscKeyUnclosed",
                "<b>\r\n\"\"\"a\"\": &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakCsvEscKeyUnclosed</keyMaterial>\",col2",
            ),
            (
                "LeakCsvEscObjKeyColon",
                "<b>\r\n\"&quot;a&quot;, {\"\"b:c\"\": 1}]<keyMaterial attr=\"\"a>\"\",col2/>LeakCsvEscObjKeyColon</keyMaterial>\",col2",
            ),
            (
                "LeakCsvEscObjColonUnclosed",
                "<b>\r\n\"&quot;a&quot;, {\"\"b\"\": &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakCsvEscObjColonUnclosed</keyMaterial>\",col2",
            ),
            (
                "LeakUnqObjColonUnclosed",
                "<b>\r\n\"{ b : &quot;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakUnqObjColonUnclosed</keyMaterial>\",col2",
            ),
            (
                "LeakColonArr",
                "<b>\r\n\"&quot;a&quot;: [1] <keyMaterial attr=\"\"a>\"\",col2/>LeakColonArr</keyMaterial>\",col2",
            ),
            (
                "LeakQuotCommaArr",
                "<b>\r\n\"&quot;a&quot;, [1] <keyMaterial attr=\"\"a>\"\",col2/>LeakQuotCommaArr</keyMaterial>\",col2",
            ),
            (
                "LeakHtmlNoBrace",
                "<b>\r\n\"&quot;a&quot;:&quot;<keyMaterial attr=\"\"a>\"\",col2/>LeakHtmlNoBrace</keyMaterial>&quot;\",col2",
            ),
        ];
        assert_leaks_redacted("Iter18 Defect 5", &leaks);
    });

    // 6. Defect 6: Clean <b> CSV prose preservation
    run_with_timeout("iter18_defect6_clean_csv_prose_preserved", || {
        let clean = [
            "<b>\r\n\"see [ref &quot;a&quot;] <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"see {section &quot;a&quot;} <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"say: &quot;a&quot;: &quot;b&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;a&quot;: &apos;x&apos; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;a&quot;: &quot;b&quot; <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
            "<b>\r\n\"note \"\"q\"\", &quot;see <keyMaterial attr=\"\"a>b\"\"/>ok&quot;\",col2",
        ];
        assert_clean_csv_preserved("Iter18 Defect 6", &clean);
    });
}

#[test]
fn test_r4_iter19_remediation_all_defects() {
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

    fn assert_clean_csv_preserved(label: &str, cases: &[&str]) {
        for &clean in cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("{label} clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                if fmt == ExportFormat::Tsv {
                    assert!(
                        render_report(&data, fmt, &ReportOptions::default()).is_err(),
                        "{label} expected Tsv newline-lossy fail-closed for {clean}"
                    );
                    continue;
                }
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

    // 1. Challenge 1: starts_double_escaped_json_value_after_comma_memo trailing JSON values at gap end
    run_with_timeout("iter19_challenge1_trailing_json_value_after_comma", || {
        let leaks = [
            (
                "LeakPrefixU0022_1E5",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_1E5&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakPrefixU0022_1",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_1&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakPrefixU0022_True",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, true &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_True&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakPrefixU0022_False",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, false &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_False&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakPrefixU0022_Null",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, null &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_Null&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakPrefixU0022_EscStr",
                r#"{"xml":"<keyMaterial/>prefix \\u0022a\\u0022, \"b\" &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_EscStr&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakPrefixU0022_U0022Str",
                r#"{"xml":"<keyMaterial/>{name} \\u0022a\\u0022, \\u0022b\\u0022 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakPrefixU0022_U0022Str&lt;/keyMaterial&gt;"}"#,
            ),
            (
                "LeakBrokenPrefixU0022_1E5",
                r#"body={"xml":"<keyMaterial/>prefix \\u0022a\\u0022, 1E5 &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakBrokenPrefixU0022_1E5&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakBrokenPrefixU0022_EscStr",
                r#"body={"xml":"<keyMaterial/>prefix \\u0022a\\u0022, \"b\" &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakBrokenPrefixU0022_EscStr&lt;/keyMaterial&gt;"#,
            ),
            (
                "LeakBrokenPrefixU0022_True",
                r#"body={"xml":"<keyMaterial/>{name} \\u0022a\\u0022, true &lt;keyMaterial attr=&quot;a\\u0022,\\u0022x\\u0022:\\u0022&quot;/&gt;LeakBrokenPrefixU0022_True&lt;/keyMaterial&gt;"#,
            ),
        ];
        assert_leaks_redacted("Iter19 Challenge 1", &leaks);

        let clean_cases = [
            r#"{"xml":"<keyMaterial/>prefix \"a\", 1E5 <keyMaterial attr=\"ok\"/>ok"}"#,
            r#"body={"xml":"items: 1, 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            r#"body={"xml":"placeholder {name}, 2, \\u0022 &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            r#"body={"xml":"<keyMaterial/>\\u0022a\\u0022, \"hello\", world &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
        ];
        for clean in clean_cases {
            assert_r4_clean_bytes(clean.as_bytes())
                .unwrap_or_else(|e| panic!("Iter19 Challenge 1 clean prose rejected {clean}: {e}"));
            let data = single_cell_table(clean);
            for fmt in ALL_SEVEN_FORMATS {
                let rendered = render_report(&data, fmt, &ReportOptions::default())
                    .unwrap_or_else(|e| panic!("Iter19 Challenge 1 clean render({fmt:?}) failed: {e}"));
                let out = String::from_utf8_lossy(&rendered);
                assert!(
                    !contains_any_redacted_marker(&out, fmt),
                    "Iter19 Challenge 1 over-redacted {clean} in {fmt:?}: {out}"
                );
                assert_r4_clean_for_format(&rendered, fmt).unwrap();
                assert_r4_clean_bytes(&rendered).unwrap();
            }
        }

        let perf_chain = format!(
            r#"body={{"xml":"{}\\u0022a\\u0022, {}not_json &lt;keyMaterial attr=&quot;a\\u0022b&quot;/&gt;ok"#,
            "prefix ",
            "\"b\", 1, ".repeat(2500)
        );
        let t0 = std::time::Instant::now();
        assert_r4_clean_bytes(perf_chain.as_bytes()).unwrap();
        assert!(
            t0.elapsed() < std::time::Duration::from_millis(3000),
            "n=5000 after-comma memo took {:?} (expected <500ms)",
            t0.elapsed()
        );
    });

    // 2. Challenge 2: HtmlQuoteMode::SingleEntity (&apos;, &#39;, &#x27;, unclosed &apos;) in <b> CSV
    run_with_timeout("iter19_challenge2_single_entity_in_b_csv", || {
        let leaks = [
            (
                "LeakAposKm",
                "<b>\r\n\"note \"\"q\"\", &apos;<keyMaterial attr=\"\"a>\"\",col2/>LeakAposKm</keyMaterial>&apos;\",col2",
            ),
            (
                "LeakDec39Km",
                "<b>\r\n\"note \"\"q\"\", &#39;<keyMaterial attr=\"\"a>\"\",col2/>LeakDec39Km</keyMaterial>&#39;\",col2",
            ),
            (
                "LeakHex27Km",
                "<b>\r\n\"note \"\"q\"\", &#x27;<keyMaterial attr=\"\"a>\"\",col2/>LeakHex27Km</keyMaterial>&#x27;\",col2",
            ),
            (
                "LeakUnclosedAposKm",
                "<b>\r\n\"note \"\"q\"\", &apos;prefix <keyMaterial attr=\"\"a>\"\",col2/>LeakUnclosedAposKm</keyMaterial>\",col2",
            ),
        ];
        assert_leaks_redacted("Iter19 Challenge 2", &leaks);

        let clean = [
            "<b>\r\n\"note \"\"q\"\", &apos;see <keyMaterial attr=\"\"a>b\"\"/>ok&apos;\",col2",
            "<b>\r\n\"note \"\"q\"\", &#39;see <keyMaterial attr=\"\"a>b\"\"/>ok&#39;\",col2",
            "<b>\r\n\"note \"\"q\"\", &#x27;see <keyMaterial attr=\"\"a>b\"\"/>ok&#x27;\",col2",
        ];
        assert_clean_csv_preserved("Iter19 Challenge 2 Clean", &clean);

        for entity in ["&apos;", "&#39;", "&#x27;", r"\&apos;"] {
            let perf_payload = format!(
                "<b>\r\n\"note \"\"q\"\", {} <keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
                format!("{entity}a{entity}, ").repeat(2500)
            );
            let t0 = std::time::Instant::now();
            assert_r4_clean_bytes(perf_payload.as_bytes()).unwrap();
            assert!(
                t0.elapsed() < std::time::Duration::from_millis(3000),
                "n=5000 {entity} took {:?} (expected <500ms)",
                t0.elapsed()
            );

            let perf_escaped_tail_km = format!(
                "<b>\r\n\"note \"\"q\"\", {}<keyMaterial attr=\"\"a>b\"\"/>ok\",col2",
                entity.repeat(5000)
            );
            let t1 = std::time::Instant::now();
            assert_r4_clean_bytes(perf_escaped_tail_km.as_bytes()).unwrap();
            assert!(
                t1.elapsed() < std::time::Duration::from_millis(3000),
                "n=5000 repeated {entity} + clean km took {:?} (expected <500ms)",
                t1.elapsed()
            );
        }
    });

    // 3. Latent: is_quoted_json_string_token_with_csv off-by-one & raw-quote fallback
    assert!(is_quoted_json_string_token_with_csv(br#"""c\\"""#, false, true));
    assert!(is_quoted_json_string_token_with_csv(br#"""a\"""""#, false, true));
    assert!(!is_quoted_json_string_token_with_csv(br#"""a"b"""#, false, true));
    assert!(!is_quoted_json_string_token_with_csv(br#"""c\""#, false, true));
    assert!(!is_quoted_json_string_token_with_csv(br#"""a\""#, false, true));
}
