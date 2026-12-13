//! Core format rendering, Merkle custody, and foundational R4 redaction tests.

use super::*;

#[test]
fn test_render_all_seven_formats_with_neutralization_and_xss_escape() {
    let data = sample_table_data();
    let opts = ReportOptions::default();

    let csv = String::from_utf8(render_report(&data, ExportFormat::Csv, &opts).unwrap()).unwrap();
    assert!(csv.contains("'=CMD|'/C calc'!A0"));

    let tsv = String::from_utf8(render_report(&data, ExportFormat::Tsv, &opts).unwrap()).unwrap();
    assert!(tsv.contains("'=CMD|'/C calc'!A0"));

    let json_bytes = render_report(&data, ExportFormat::Json, &opts).unwrap();
    let json_val: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(json_val.as_array().unwrap().len(), 2);

    let jsonl = String::from_utf8(render_report(&data, ExportFormat::Jsonl, &opts).unwrap()).unwrap();
    assert_eq!(jsonl.lines().count(), 2);

    let html = String::from_utf8(render_report(&data, ExportFormat::Html, &opts).unwrap()).unwrap();
    assert!(!html.contains("<script>alert(1)</script>"));
    assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));

    let html_v = String::from_utf8(render_report(&data, ExportFormat::HtmlVertical, &opts).unwrap()).unwrap();
    assert!(!html_v.contains("<script>alert(1)</script>"));
    assert!(html_v.contains("&lt;script&gt;"));

    let md = String::from_utf8(render_report(&data, ExportFormat::Markdown, &opts).unwrap()).unwrap();
    assert!(md.contains("| Process | Local Port | Note |"));
}

#[test]
fn test_batch_export_merkle_custody_and_tamper_detection() {
    let dir = TempDirGuard::new("merkle");
    let data = sample_table_data();
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let opts = ReportOptions::default();

    let manifest = export_table_formats(&data, dir.path(), "report", &all_formats, &opts).unwrap();
    assert_eq!(manifest.artifact_count, 7);
    assert_eq!(manifest.leaves.len(), 7);
    assert_eq!(manifest.merkle_root_sha256.len(), 64);
    assert_eq!(manifest.merkle_root_sha512.len(), 128);

    let custody_file = dir.path().join("report.custody.json");
    assert!(custody_file.is_file());
    verify_custody_manifest_file(&custody_file).unwrap();

    // Tamper 1 byte in the CSV artifact and confirm verification fails.
    let csv_path = Path::new(&manifest.leaves[0].path);
    let mut bytes = fs::read(csv_path).unwrap();
    bytes[0] ^= 0xFF;
    fs::write(csv_path, &bytes).unwrap();

    let err = verify_custody_manifest_file(&custody_file).unwrap_err();
    assert!(matches!(err, ReportError::CustodyVerificationFailed(_)));
}

#[test]
fn test_write_single_report_with_custody() {
    let dir = TempDirGuard::new("single");
    let data = sample_table_data();
    let out = dir.path().join("out.json");
    let custody = dir.path().join("out.custody.json");
    let manifest = write_single_report_with_custody(
        &data,
        &out,
        ExportFormat::Json,
        Some(&custody),
        &ReportOptions::default(),
    )
    .unwrap();
    assert_eq!(manifest.artifact_count, 1);
    verify_custody_manifest_file(&custody).unwrap();
}

#[test]
fn test_r4_redaction_strips_keymaterial_and_sensitive_headers() {
    let schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
    );
    let row = Row::new(
        1,
        vec![CellValue::Text(
            "<WLANProfile><sharedKey><keyMaterial>TopSecretWiFi123</keyMaterial></sharedKey></WLANProfile>".to_string(),
        )],
    )
    .with_detail_json(json!({
        "headers": {
            "Authorization": "Bearer secret-jwt-token",
            "Cookie": "theme=dark; JSESSIONID=supersecret; lang=en",
            "User-Agent": "net2rust-test/1.0"
        },
        "profile_xml": "<keyMaterial>NestedSecretPass</keyMaterial>"
    }))
    .with_raw_bytes(b"<keyMaterial>RawBytesSecret</keyMaterial>".to_vec());

    let data = TableData {
        schema,
        rows: vec![row],
        total_rows: 1,
    };

    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;

    let json_out = String::from_utf8(render_report(&data, ExportFormat::Json, &opts).unwrap()).unwrap();
    assert!(!json_out.contains("TopSecretWiFi123"));
    assert!(!json_out.contains("NestedSecretPass"));
    assert!(!json_out.contains("secret-jwt-token"));
    assert!(!json_out.contains("supersecret"));
    assert!(json_out.contains("[REDACTED]"));
    assert!(json_out.contains("net2rust-test/1.0"));

    let sanitized = sanitize_table_for_report(&data);
    let raw_str = String::from_utf8_lossy(sanitized.rows[0].raw_bytes.as_deref().unwrap());
    assert!(!raw_str.contains("RawBytesSecret"));
    assert!(raw_str.contains("<keyMaterial>[REDACTED]</keyMaterial>"));
}

#[test]
fn test_export_table_formats_rejects_empty_formats() {
    let dir = TempDirGuard::new("empty_fmt");
    let err = export_table_formats(&sample_table_data(), dir.path(), "x", &[], &ReportOptions::default()).unwrap_err();
    assert!(matches!(err, ReportError::InvalidArgument(_)));
}

#[test]
fn test_assert_r4_clean_bytes_self_closing_escaped_and_truncated_edge_cases() {
    // Self-closing tags (with or without sibling text and quoted `/>` / `>`) must be allowed across all 7 formats.
    let xml_cases = [
        "<WLANProfile><keyMaterial/>sibling</WLANProfile>",
        r#"<WLANProfile><keyMaterial attr="x/>" />sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr="x>y" />sibling</WLANProfile>"#,
        "<WLANProfile><keyMaterial attr='x/>' />sibling</WLANProfile>",
        "<wlan:WLANProfile><wlan:keyMaterialType>passPhrase</wlan:keyMaterialType><wlan:keyMaterial attr=\"x/>\" />sibling</wlan:WLANProfile>",
    ];

    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];

    for xml in xml_cases {
        assert_r4_clean_bytes(xml.as_bytes()).unwrap_or_else(|e| panic!("self-closing rejected for {xml}: {e}"));
        let schema = TableSchema::new(
            "radio.wifi-profiles",
            "WLAN Profiles",
            vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(xml.to_string())])],
            total_rows: 1,
        };
        for fmt in all_formats {
            render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) rejected {xml}: {e}"));
        }
    }

    // HTML-escaped self-closing and redacted forms pass directly.
    assert_r4_clean_bytes(b"&lt;keyMaterial/&gt;sibling").unwrap();
    assert_r4_clean_bytes(b"&lt;keyMaterial attr=&quot;x/&gt;&quot; /&gt;sibling").unwrap();
    assert_r4_clean_bytes(b"&lt;keyMaterial&gt;[REDACTED]&lt;/keyMaterial&gt;").unwrap();

    // Unredacted, HTML-escaped, substring-[REDACTED], empty, and truncated forms must ALL fail.
    let bad_cases: &[&[u8]] = &[
        b"<keyMaterial>Secret</keyMaterial>",
        br#"<keyMaterial attr="x/>">Secret</keyMaterial>"#,
        br#""<keyMaterial attr=""x/>"">Secret</keyMaterial>""#,
        b"&lt;keyMaterial&gt;Secret&lt;/keyMaterial&gt;",
        b"&lt;wlan:keyMaterial&gt;Secret&lt;/wlan:keyMaterial&gt;",
        b"&lt;keyMaterial attr=&quot;x/&gt;&quot;&gt;Secret&lt;/keyMaterial&gt;",
        b"<keyMaterial>Secret",
        b"<keyMaterial attr=\"x\">Secret",
        b"&lt;keyMaterial&gt;Secret",
        b"<keyMaterial>[REDACTED] extra</keyMaterial>",
        b"<keyMaterial></keyMaterial>",
    ];
    for bad in bad_cases {
        let res = assert_r4_clean_bytes(bad);
        assert!(
            res.is_err(),
            "expected R4 failure for {:?}",
            String::from_utf8_lossy(bad)
        );
    }

    // Verify enforce_r4_redaction=false on HTML-escaped output still gets caught if caller checks bytes.
    let leak_schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
    );
    let leak_data = TableData {
        schema: leak_schema,
        rows: vec![Row::new(
            1,
            vec![CellValue::Text("<keyMaterial>Secret</keyMaterial>".into())],
        )],
        total_rows: 1,
    };
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };
    let html_bytes = render_report(&leak_data, ExportFormat::Html, &unredacted_opts).unwrap();
    assert!(assert_r4_clean_bytes(&html_bytes).is_err());
}

#[test]
fn test_r4_redaction_handles_array_headers_and_nested_non_headers_auth_keys() {
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("url", "URL", ColumnType::Text)],
    );
    let row = Row::new(1, vec![CellValue::Text("https://example.com".to_string())]).with_detail_json(json!({
        "headers": {
            "Authorization": ["Bearer MultiValSecret8"],
            "Cookie": ["theme=dark; sid=MultiCookieSecret9"],
            "User-Agent": ["ua/1.0"]
        },
        "request_headers": [
            {"Authorization": "Bearer ArrayObjSecret"},
            {"name": "X-Auth", "value": ["ArrayNamedSecret1", "ArrayNamedSecret2"]},
            ["Cookie", "auth_token=PairSecret"]
        ],
        "alt_headers": {
            "X-Auth": "AltXAuthSecret10",
            "X-Token": ["AltXToken1", "AltXToken2"],
            "X-Session-Id": "SessSecret",
            "X-Jwt-Token": "JwtSecret",
            "X-Bearer-Token": "BearerSecret",
            "Set-Cookie2": "session_id=Cookie2Secret; Version=1",
            "Content-Type": "application/json"
        }
    }));

    let data = TableData {
        schema,
        rows: vec![row],
        total_rows: 1,
    };
    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;

    let json_out = String::from_utf8(render_report(&data, ExportFormat::Json, &opts).unwrap()).unwrap();
    for secret in [
        "MultiValSecret8",
        "MultiCookieSecret9",
        "ArrayObjSecret",
        "ArrayNamedSecret1",
        "ArrayNamedSecret2",
        "PairSecret",
        "AltXAuthSecret10",
        "AltXToken1",
        "AltXToken2",
        "SessSecret",
        "JwtSecret",
        "BearerSecret",
        "Cookie2Secret",
    ] {
        assert!(!json_out.contains(secret), "leaked secret '{secret}' in: {json_out}");
    }
    assert!(json_out.contains("ua/1.0"));
    assert!(json_out.contains("theme=dark"));
    assert!(json_out.contains("application/json"));
}

#[test]
fn test_r4_utf8_inside_keymaterial_all_formats_no_panic() {
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let payloads = [
        r#"<WLANProfile><keyMaterial attr="café"/>sibling</WLANProfile>"#,
        "<WLANProfile><keyMaterial café/>sibling</WLANProfile>",
        r#"<WLANProfile><keyMaterial attr="日本語🔑"/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr="日本語🔑">SecretUtf8Pass</keyMaterial></WLANProfile>"#,
    ];

    for payload in payloads {
        let schema = TableSchema::new(
            "radio.wifi-profiles",
            "WLAN Profiles",
            vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(payload.to_string())])],
            total_rows: 1,
        };
        for fmt in all_formats {
            let bytes = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for UTF-8 payload {payload}: {e}"));
            let out = String::from_utf8_lossy(&bytes);
            assert!(
                !out.contains("SecretUtf8Pass"),
                "UTF-8 payload leaked secret in {fmt:?}: {out}"
            );
        }
    }

    // Direct HTML-escaped UTF-8 check (both clean self-closing and unredacted secret).
    assert_r4_clean_bytes("<p>&lt;keyMaterial attr=&quot;café&quot;/&gt;sibling</p>".as_bytes()).unwrap();
    assert_r4_clean_bytes("<p>&lt;keyMaterial café/&gt;sibling</p>".as_bytes()).unwrap();
    assert!(
        assert_r4_clean_bytes("<p>&lt;keyMaterial attr=&quot;café&quot;&gt;Secret&lt;/keyMaterial&gt;</p>".as_bytes())
            .is_err()
    );
}

#[test]
fn test_r4_csv_attribute_quotes_and_raw_empty_attribute_edge_cases() {
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let valid_self_closing = [
        r#"<WLANProfile><keyMaterial attr=">"/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr=" >"/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr="/>"/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr=" />"/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr=""/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr="\"/>sibling</WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr="" attr2=">"/>sibling</WLANProfile>"#,
    ];

    for xml in valid_self_closing {
        assert_r4_clean_bytes(xml.as_bytes()).unwrap_or_else(|e| panic!("raw self-closing rejected {xml}: {e}"));
        let schema = TableSchema::new(
            "radio.wifi-profiles",
            "WLAN Profiles",
            vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(xml.to_string())])],
            total_rows: 1,
        };
        for fmt in all_formats {
            render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for {xml}: {e}"));
        }
    }

    // Unredacted CSV exports with `/>` or ` />` or `>` inside attribute must ALL be caught by assert_r4_clean_bytes.
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };
    let leaky_xmls = [
        r#"<WLANProfile><keyMaterial attr="/>">SecretCsvSlash1</keyMaterial></WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr=" />">SecretCsvSpaceSlash2</keyMaterial></WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr=">">SecretCsvGt3</keyMaterial></WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr="\">SecretCsvBackslash4</keyMaterial></WLANProfile>"#,
        r#"<WLANProfile><keyMaterial attr1="" attr2="/>">SecretRawEmptyPlusSlash5</keyMaterial></WLANProfile>"#,
    ];
    for xml in leaky_xmls {
        assert!(
            assert_r4_clean_bytes(xml.as_bytes()).is_err(),
            "raw leak bypassed: {xml}"
        );
        let schema = TableSchema::new(
            "radio.wifi-profiles",
            "WLAN Profiles",
            vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(xml.to_string())])],
            total_rows: 1,
        };
        let csv_bytes = render_report(&data, ExportFormat::Csv, &unredacted_opts).unwrap();
        assert!(
            assert_r4_clean_bytes(&csv_bytes).is_err(),
            "CSV leak bypassed assert_r4_clean_bytes for {xml}: {}",
            String::from_utf8_lossy(&csv_bytes)
        );
    }
}

#[test]
fn test_r4_include_detail_json_with_csv_and_markdown_escaped_quotes() {
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let clean_details = [
        json!({"xml": r#"<WLANProfile><keyMaterial attr=">"/>ok</WLANProfile>"#}),
        json!({"xml": r#"<WLANProfile><keyMaterial attr=""/>ok</WLANProfile>"#}),
        json!({"xml": r#"<WLANProfile><keyMaterial attr="a\"/>ok</WLANProfile>"#}),
    ];

    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;

    for detail in clean_details {
        let schema = TableSchema::new(
            "radio.wifi-profiles",
            "WLAN Profiles",
            vec![ColumnDef::new("id", "ID", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text("row1".to_string())]).with_detail_json(detail.clone())],
            total_rows: 1,
        };
        for fmt in all_formats {
            render_report(&data, fmt, &opts)
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) with detail_json failed for {detail}: {e}"));
        }
    }

    // Unredacted detail_json exported to CSV / Markdown must still be rejected by assert_r4_clean_bytes.
    let unredacted_opts = ReportOptions {
        export: opts.export.clone(),
        enforce_r4_redaction: false,
    };
    let leak_schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("id", "ID", ColumnType::Text)],
    );
    let leak_data = TableData {
        schema: leak_schema,
        rows: vec![Row::new(1, vec![CellValue::Text("row1".to_string())]).with_detail_json(
            json!({"xml": r#"<WLANProfile><keyMaterial attr="/>">Secret</keyMaterial></WLANProfile>"#}),
        )],
        total_rows: 1,
    };
    for fmt in [ExportFormat::Csv, ExportFormat::Markdown] {
        let exported = render_report(&leak_data, fmt, &unredacted_opts).unwrap();
        assert!(
            assert_r4_clean_bytes(&exported).is_err(),
            "unredacted detail_json in {fmt:?} bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(&exported)
        );
    }

    // Even backslash count before `""` (`\\\\""`) inside DoubleCsvJson must NOT prematurely exit DoubleCsvJson.
    let even_bs_csv_json = br#""{""xml"":""<keyMaterial attr=\""a\\\\""b/>\""">SecretEvenBs</keyMaterial>""}""#;
    assert!(assert_r4_clean_bytes(even_bs_csv_json).is_err());
}

#[test]
fn test_r4_markdown_br_newline_inside_keymaterial_tag() {
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };
    let leak_schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
    );
    let leak_data = TableData {
        schema: leak_schema.clone(),
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(
                "<WLANProfile><keyMaterial\n>MdNewlineSecret123</keyMaterial></WLANProfile>".to_string(),
            )],
        )],
        total_rows: 1,
    };

    let md_unredacted = render_report(&leak_data, ExportFormat::Markdown, &unredacted_opts).unwrap();
    assert!(
        assert_r4_clean_bytes(&md_unredacted).is_err(),
        "Markdown <keyMaterial<br>> bypassed assert_r4_clean_bytes: {}",
        String::from_utf8_lossy(&md_unredacted)
    );

    let md_redacted = render_report(&leak_data, ExportFormat::Markdown, &ReportOptions::default()).unwrap();
    let md_str = String::from_utf8(md_redacted).unwrap();
    assert!(!md_str.contains("MdNewlineSecret123"));
    assert!(contains_redacted_marker(&md_str, ExportFormat::Markdown));

    // Self-closing and redacted forms with `<br>` inside opening/closing tags must pass cleanly.
    assert_r4_clean_bytes(b"| <WLANProfile><keyMaterial<br>/>sibling</WLANProfile> |").unwrap();
    assert_r4_clean_bytes(b"| <WLANProfile><keyMaterial<br>>[REDACTED]</keyMaterial<br>></WLANProfile> |").unwrap();
}

#[test]
fn test_r4_redaction_headers_string_string_array_and_nested_object_sensitive_keys() {
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("url", "URL", ColumnType::Text)],
    );
    let row_single = Row::new(1, vec![CellValue::Text("https://example.com/1".to_string())]).with_detail_json(json!({
        "headers": "Authorization: Bearer RawStringSecret99"
    }));
    let row_array = Row::new(2, vec![CellValue::Text("https://example.com/2".to_string())]).with_detail_json(json!({
        "headers": [
            "Authorization: Bearer ArrStrSecret88",
            "Cookie: theme=dark; sid=ArrCookie88",
            "User-Agent: net2rust-agent/1.0"
        ],
        "request_headers": "Host: example.com\r\nAuthorization: Bearer BlockSecret77\r\nCookie: sid=BlockCookie77",
        "Authorization": { "raw": "Bearer NestedObjAuthSecret66" },
        "Cookie": { "raw": "lang=en; sid=NestedObjCookieSecret55" }
    }));

    let data = TableData {
        schema,
        rows: vec![row_single, row_array],
        total_rows: 2,
    };
    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;

    let json_out = String::from_utf8(render_report(&data, ExportFormat::Json, &opts).unwrap()).unwrap();
    for secret in [
        "RawStringSecret99",
        "ArrStrSecret88",
        "ArrCookie88",
        "BlockSecret77",
        "BlockCookie77",
        "NestedObjAuthSecret66",
        "NestedObjCookieSecret55",
    ] {
        assert!(!json_out.contains(secret), "leaked secret '{secret}' in: {json_out}");
    }
    assert!(json_out.contains("Authorization: [REDACTED]"));
    assert!(json_out.contains("Cookie: theme=dark; sid=[REDACTED]"));
    assert!(json_out.contains("User-Agent: net2rust-agent/1.0"));
    assert!(json_out.contains("lang=en; sid=[REDACTED]"));
}

#[test]
fn test_r4_multiline_csv_clean_and_unredacted_caught() {
    let schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
    );

    let clean_xml = "<WLANProfile><keyMaterial attr=\"line1\n>line2\"/>ok</WLANProfile>";
    let clean_data = TableData {
        schema: schema.clone(),
        rows: vec![Row::new(1, vec![CellValue::Text(clean_xml.to_string())])],
        total_rows: 1,
    };
    let clean_csv = render_report(&clean_data, ExportFormat::Csv, &ReportOptions::default()).unwrap();
    assert_r4_clean_bytes(&clean_csv).expect("clean multiline CSV must pass assert_r4_clean_bytes");

    let leak_xml = "<WLANProfile><keyMaterial attr=\"line1\n/>line2\">MultilineCsvSecret</keyMaterial></WLANProfile>";
    let leak_data = TableData {
        schema,
        rows: vec![Row::new(1, vec![CellValue::Text(leak_xml.to_string())])],
        total_rows: 1,
    };
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };
    let leak_csv = render_report(&leak_data, ExportFormat::Csv, &unredacted_opts).unwrap();
    assert!(
        assert_r4_clean_bytes(&leak_csv).is_err(),
        "multiline CSV leak bypassed assert_r4_clean_bytes: {}",
        String::from_utf8_lossy(&leak_csv)
    );
    assert!(
        assert_r4_clean_for_format(&leak_csv, ExportFormat::Csv).is_err(),
        "multiline CSV leak bypassed assert_r4_clean_for_format"
    );

    // Redacted default export of the multiline payload must succeed and strip the secret.
    let redacted_csv = render_report(&leak_data, ExportFormat::Csv, &ReportOptions::default()).unwrap();
    let redacted_str = String::from_utf8_lossy(&redacted_csv);
    assert!(!redacted_str.contains("MultilineCsvSecret"));
    assert!(redacted_str.contains("[REDACTED]"));
}

#[test]
fn test_r4_markdown_and_tsv_same_line_empty_attr_clean_and_leak() {
    let schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![
            ColumnDef::new("c1", "C1", ColumnType::Text),
            ColumnDef::new("c2", "C2", ColumnType::Text),
            ColumnDef::new("c3", "C3", ColumnType::Text),
        ],
    );

    let clean_data = TableData {
        schema: schema.clone(),
        rows: vec![Row::new(
            1,
            vec![
                CellValue::Text(r#"<keyMaterial a=""/>ok"#.to_string()),
                CellValue::Text(r#"note=""value"#.to_string()),
                CellValue::Text("ok".to_string()),
            ],
        )],
        total_rows: 1,
    };

    for fmt in [ExportFormat::Markdown, ExportFormat::Tsv] {
        let bytes = render_report(&clean_data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("clean same-line empty attr failed for {fmt:?}: {e}"));
        assert_r4_clean_bytes(&bytes).unwrap_or_else(|e| panic!("assert_r4_clean_bytes failed for clean {fmt:?}: {e}"));
    }

    let leak_data = TableData {
        schema,
        rows: vec![Row::new(
            1,
            vec![
                CellValue::Text(r#"<keyMaterial a="">BypassEmptyAttrSecret</keyMaterial>"#.to_string()),
                CellValue::Text(r#"note="""#.to_string()),
                CellValue::Text("<x/>".to_string()),
            ],
        )],
        total_rows: 1,
    };
    let unredacted_opts = ReportOptions {
        enforce_r4_redaction: false,
        ..Default::default()
    };

    for fmt in [ExportFormat::Markdown, ExportFormat::Tsv] {
        let leak_bytes = render_report(&leak_data, fmt, &unredacted_opts).unwrap();
        assert!(
            assert_r4_clean_bytes(&leak_bytes).is_err(),
            "same-line empty-attr leak bypassed assert_r4_clean_bytes in {fmt:?}: {}",
            String::from_utf8_lossy(&leak_bytes)
        );
        assert!(
            assert_r4_clean_for_format(&leak_bytes, fmt).is_err(),
            "same-line empty-attr leak bypassed assert_r4_clean_for_format in {fmt:?}"
        );
    }

    let raw_leak = br#"| <keyMaterial a="">BypassEmptyAttrSecret</keyMaterial> | note="" | <x/> |"#;
    assert!(assert_r4_clean_bytes(raw_leak).is_err());
}

#[test]
fn test_r4_markdown_raw_backslash_quote_and_detail_json() {
    let schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
    );

    let clean_raw_cell = r#"<WLANProfile><keyMaterial attr=\" >"/>ok</WLANProfile>"#;
    let clean_data = TableData {
        schema: schema.clone(),
        rows: vec![Row::new(1, vec![CellValue::Text(clean_raw_cell.to_string())])],
        total_rows: 1,
    };

    let md_bytes = render_report(&clean_data, ExportFormat::Markdown, &ReportOptions::default())
        .expect("clean Markdown with raw backslash-quote must pass");
    assert_r4_clean_bytes(&md_bytes).expect("assert_r4_clean_bytes must pass on clean Markdown raw backslash-quote");

    // Also ensure Markdown detail_json with `\" >\"` in JSON string passes when self-closing and fails when unredacted.
    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;
    let json_clean_data = TableData {
        schema: schema.clone(),
        rows: vec![
            Row::new(1, vec![CellValue::Text("row1".to_string())])
                .with_detail_json(json!({"xml": r#"<WLANProfile><keyMaterial attr=" >"/>ok</WLANProfile>"#})),
        ],
        total_rows: 1,
    };
    let md_json_clean = render_report(&json_clean_data, ExportFormat::Markdown, &opts).unwrap();
    assert_r4_clean_bytes(&md_json_clean).unwrap();

    let unredacted_opts = ReportOptions {
        export: opts.export,
        enforce_r4_redaction: false,
    };
    let json_leak_data = TableData {
        schema,
        rows: vec![Row::new(1, vec![CellValue::Text("row1".to_string())]).with_detail_json(
            json!({"xml": r#"<WLANProfile><keyMaterial attr=" />">MdJsonSecret</keyMaterial></WLANProfile>"#}),
        )],
        total_rows: 1,
    };
    let md_json_leak = render_report(&json_leak_data, ExportFormat::Markdown, &unredacted_opts).unwrap();
    assert!(assert_r4_clean_bytes(&md_json_leak).is_err());
    assert!(assert_r4_clean_for_format(&md_json_leak, ExportFormat::Markdown).is_err());
}

#[test]
fn test_r4_json_escaped_whitespace_tag_boundaries() {
    let bad_payloads: &[&[u8]] = &[
        br#"{"xml":"<keyMaterial\n>Secret</keyMaterial>"}"#,
        br#"{"xml":"<keyMaterial\r>Secret</keyMaterial>"}"#,
        br#"{"xml":"<keyMaterial\t>Secret</keyMaterial>"}"#,
        br#"{"xml":"<keyMaterial\n>Secret</keyMaterial\n>"}"#,
        br#"{"xml":"<keyMaterial\t>[REDACTED] extra</keyMaterial\r>"}"#,
    ];
    for payload in bad_payloads {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "JSON-escaped whitespace tag bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let clean_payloads: &[&[u8]] = &[
        br#"{"xml":"<keyMaterial\n/>ok"}"#,
        br#"{"xml":"<keyMaterial\n>[REDACTED]</keyMaterial\n>"}"#,
        br#"{"xml":"<keyMaterial\t>[REDACTED]</keyMaterial\r\n>"}"#,
    ];
    for payload in clean_payloads {
        assert_r4_clean_bytes(payload).unwrap_or_else(|e| {
            panic!(
                "clean JSON-escaped whitespace tag rejected {}: {e}",
                String::from_utf8_lossy(payload)
            )
        });
    }
}

#[test]
fn test_r4_redaction_header_aliases_sibling_fields_and_http_headers() {
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("url", "URL", ColumnType::Text)],
    );
    let row = Row::new(1, vec![CellValue::Text("https://example.com".to_string())]).with_detail_json(json!({
        "headers": [
            {"name": "Authorization", "raw": "Bearer AdvNameRawSecret"},
            {"name": "Authorization", "values": ["Bearer AdvNameValuesSecret"]},
            {"header": "Authorization", "value": "Bearer AdvHeaderKeySecret"},
            {"header": "User-Agent", "value": "net2rust-ua/2.0"}
        ],
        "http_headers": "Host: a\nAuthorization: Bearer HttpHeadersStrSecret",
        "raw_headers": "Cookie: theme=dark; sid=RawHeadersCookieSecret\r\nX-Api-Key: RawHeadersApiKeySecret"
    }));

    let data = TableData {
        schema,
        rows: vec![row],
        total_rows: 1,
    };
    let sanitized = sanitize_table_for_report(&data);
    let sanitized_str = serde_json::to_string(&sanitized.rows[0].detail_json).unwrap();

    for secret in [
        "AdvNameRawSecret",
        "AdvNameValuesSecret",
        "AdvHeaderKeySecret",
        "HttpHeadersStrSecret",
        "RawHeadersCookieSecret",
        "RawHeadersApiKeySecret",
    ] {
        assert!(
            !sanitized_str.contains(secret),
            "leaked secret '{secret}' in: {sanitized_str}"
        );
    }
    assert!(sanitized_str.contains("net2rust-ua/2.0"));
    assert!(sanitized_str.contains("Host: a"));
    assert!(sanitized_str.contains("theme=dark"));

    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;
    let json_out = String::from_utf8(render_report(&data, ExportFormat::Json, &opts).unwrap()).unwrap();
    assert!(!json_out.contains("AdvNameRawSecret"));
    assert!(!json_out.contains("HttpHeadersStrSecret"));
    assert!(json_out.contains("net2rust-ua/2.0"));
}

#[test]
fn test_r4_unclosed_quote_csv_and_decoded_leading_quote_cells() {
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let schema = TableSchema::new(
        "radio.wifi-profiles",
        "WLAN Profiles",
        vec![ColumnDef::new("xml", "XML", ColumnType::Text)],
    );
    let clean_data = TableData {
        schema,
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(r#""<keyMaterial a=""/>ok"#.to_string())],
        )],
        total_rows: 1,
    };
    for fmt in all_formats {
        let rendered = render_report(&clean_data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("render_report({fmt:?}) rejected clean leading-quote cell: {e}"));
        assert_r4_clean_for_format(&rendered, fmt)
            .unwrap_or_else(|e| panic!("assert_r4_clean_for_format({fmt:?}) failed: {e}"));
    }

    // Direct `assert_r4_clean_bytes` must pass unclosed-quote clean forms and reject R4 bypass.
    assert_r4_clean_bytes(br#""<keyMaterial a=""/>ok"#).unwrap();
    assert_r4_clean_bytes(br#"col1,"<keyMaterial a=""/>ok"#).unwrap();
    assert!(
        assert_r4_clean_bytes(br#"col1,"<keyMaterial a="">Secret</keyMaterial> | note="" | <x/>"#).is_err(),
        "unclosed-quote CSV R4 bypass was not caught"
    );
}

#[test]
fn test_r4_compact_json_trailing_backslash_and_tsv_tab_column_boundaries() {
    // Compact JSON strings ending in `\\"` must close outside Markdown tables.
    assert_r4_clean_bytes(br#"["\\"]	<keyMaterial attr=\" >"/>ok"#).unwrap();
    assert_r4_clean_bytes(br#"{"p":"C:\\"}	<keyMaterial attr=\" >"/>ok"#).unwrap();
    assert!(
        assert_r4_clean_bytes(br#"["\\"]	<keyMaterial attr=\"a">Secret</keyMaterial><x attr=\"/>"#).is_err(),
        "TSV backslash-desync R4 bypass was not caught"
    );

    // Raw `\t` must isolate broken JSON in column 1 from column 2.
    assert_r4_clean_bytes(b"{\"a\":\"unclosed\t<keyMaterial attr=\\\" >\"/>ok\tok").unwrap();
    assert!(
        assert_r4_clean_bytes(
            b"{\"a\":\"unclosed\t<keyMaterial attr=\\\" >\">TsvColLeakSecret</keyMaterial>\tnote=\\\" />"
        )
        .is_err(),
        "TSV broken-JSON column-1 leak bypassed assert_r4_clean_bytes"
    );

    // Compact JSON array with `",` must not be misclassified as CSV-quoted fields.
    assert_r4_clean_bytes(br#"["ok","<keyMaterial a=\"b\",c/>ok","end"]"#).unwrap();
    assert_r4_clean_bytes(br#"col1,["ok","<keyMaterial a=\"b\",c/>ok","end"]"#).unwrap();
    assert!(assert_r4_clean_bytes(br#"["ok","<keyMaterial a=\"b\",c>Secret</keyMaterial>","end"]"#).is_err());
    // Unbalanced `"` inside XML (`a=b"`) is treated as an unclosed attribute quote, matching r4.rs.
    assert!(assert_r4_clean_bytes(br#"["ok","<keyMaterial a=b\",c/>ok","end"]"#).is_err());
}

#[test]
fn test_r4_json_unicode_escapes_and_nested_json_strings() {
    // Direct assert_r4_clean_bytes must catch \u003c/\u003C/\u0020/\u002f/\u003e/\u000a forms.
    let bad_payloads: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial\u003eSecret\u003c/keyMaterial\u003e"}"#,
        br#"{"xml":"\u003CkeyMaterial\u003ESecret\u003C/keyMaterial\u003E"}"#,
        br#"{"xml":"<keyMaterial\u0020>Secret</keyMaterial>"}"#,
        br#"{"xml":"<keyMaterial\u000a>Secret</keyMaterial\u000d>"}"#,
        br#"{"xml":"\\u003ckeyMaterial\\u003eSecret\\u003c\\u002fkeyMaterial\\u003e"}"#,
        br#"{"xml":"\u003cwlan:keyMaterial\u003eSecret\u003c/wlan:keyMaterial\u003e"}"#,
    ];
    for payload in bad_payloads {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "JSON Unicode escape bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let clean_payloads: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial\u002f\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\"\u003e\"\u002f\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial\u003e[REDACTED]\u003c\u002fkeyMaterial\u003e"}"#,
    ];
    for payload in clean_payloads {
        assert_r4_clean_bytes(payload).unwrap_or_else(|e| {
            panic!(
                "clean JSON Unicode escape tag rejected {}: {e}",
                String::from_utf8_lossy(payload)
            )
        });
    }

    // render_report must sanitize nested JSON strings, prefixed `body={...}`, and detail_json nested strings.
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
    );
    let rows = vec![
        Row::new(
            1,
            vec![CellValue::Text(
                r#"{"xml":"\u003ckeyMaterial\u003eNestedU003cSecret\u003c/keyMaterial\u003e"}"#.to_string(),
            )],
        ),
        Row::new(
            2,
            vec![CellValue::Text(
                r#"body={"xml":"\u003ckeyMaterial\u003ePrefixedU003cSecret\u003c/keyMaterial\u003e"}"#.to_string(),
            )],
        ),
        Row::new(
            3,
            vec![CellValue::Text(
                r#"body={"xml":"\\u003ckeyMaterial\\u003eDoubleEscU003cSecret\\u003c/keyMaterial\\u003e"}"#.to_string(),
            )],
        ),
        Row::new(
            4,
            vec![CellValue::Text(
                r#"{"xml":"<keyMaterial\n>NestedWsSecret</keyMaterial>"}"#.to_string(),
            )],
        ),
        Row::new(
            5,
            vec![CellValue::Text(
                r#"body={"xml":"\u003ckeyMaterial\u003eBrokenJsonSecret\u003c/keyMaterial\u003e"#.to_string(),
            )],
        ),
        Row::new(6, vec![CellValue::Text("ok".to_string())]).with_detail_json(json!({
            "raw_payload": "{\"headers\":{\"Authorization\":\"Bearer NestedJsonHdrSecret\"}}"
        })),
    ];

    let data = TableData {
        schema,
        rows,
        total_rows: 6,
    };
    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;

    let json_out = String::from_utf8(render_report(&data, ExportFormat::Json, &opts).unwrap()).unwrap();
    for secret in [
        "NestedU003cSecret",
        "PrefixedU003cSecret",
        "DoubleEscU003cSecret",
        "NestedWsSecret",
        "BrokenJsonSecret",
        "NestedJsonHdrSecret",
    ] {
        assert!(!json_out.contains(secret), "leaked secret '{secret}' in: {json_out}");
    }
    assert!(json_out.contains("[REDACTED]"));
}

#[test]
fn test_r4_redaction_additional_header_aliases_tuples_prefixes_and_top_level_descriptor() {
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("url", "URL", ColumnType::Text)],
    );
    let row_array_and_keys =
        Row::new(1, vec![CellValue::Text("https://example.com/1".to_string())]).with_detail_json(json!({
            "headers": [
                {"header_name": "Authorization", "value": "Bearer HeaderNameAliasSecret"},
                {"field": "Cookie", "value": "theme=dark; sid=FieldAliasSecret"},
                ["Authorization", "Bearer Tuple3Secret", "extra"],
                ["User-Agent", "net2rust-ua/3.0", "keep-extra"]
            ],
            "http_header": "Authorization: Bearer SingularHttpHeaderSecret",
            "headers_raw": "Authorization: Bearer HeadersRawSuffixSecret"
        }));
    let row_top_descriptor =
        Row::new(2, vec![CellValue::Text("https://example.com/2".to_string())]).with_detail_json(json!({
            "headers": {
                "name": "Authorization",
                "data": "Bearer TopObjDataSecret"
            }
        }));

    let data = TableData {
        schema,
        rows: vec![row_array_and_keys, row_top_descriptor],
        total_rows: 2,
    };
    let mut opts = ReportOptions::default();
    opts.export.include_detail_json = true;

    let json_out = String::from_utf8(render_report(&data, ExportFormat::Json, &opts).unwrap()).unwrap();
    for secret in [
        "HeaderNameAliasSecret",
        "FieldAliasSecret",
        "Tuple3Secret",
        "SingularHttpHeaderSecret",
        "HeadersRawSuffixSecret",
        "TopObjDataSecret",
    ] {
        assert!(!json_out.contains(secret), "leaked secret '{secret}' in: {json_out}");
    }
    assert!(json_out.contains("net2rust-ua/3.0"));
    assert!(json_out.contains("keep-extra"));
    assert!(json_out.contains("theme=dark"));
}

#[test]
fn test_r4_double_json_bare_quote_termination_and_render() {
    let bare_quote_bypasses: &[&[u8]] = &[
        br#"{"a":"<keyMaterial attr=\"x">Secret</keyMaterial>\" />"}"#,
        br#"{"a":"\u003ckeyMaterial attr=\"x"\u003eSecret\u003c/keyMaterial\u003e\" />"}"#,
        br#""{""a"":""<keyMaterial attr=\""x"">Secret</keyMaterial>\"" />""}""#,
        br#""{""a"":""<keyMaterial attr=\""x"">Secret</keyMaterial>\"" />""}"#,
        br#"| {"a":"<keyMaterial attr=\\"x">Secret</keyMaterial>\\" />"} |"#,
    ];
    for payload in bare_quote_bypasses {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "bare-quote Double*Json R4 bypass was not caught: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
    );
    let data = TableData {
        schema,
        rows: vec![Row::new(
            1,
            vec![CellValue::Text(
                r#"{"a":"\u003ckeyMaterial attr=\"x"\u003eSecret\u003c/keyMaterial\u003e\" />"}"#.to_string(),
            )],
        )],
        total_rows: 1,
    };
    for fmt in all_formats {
        let rendered = render_report(&data, fmt, &ReportOptions::default())
            .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed on bare-quote broken JSON: {e}"));
        let out = String::from_utf8_lossy(&rendered);
        assert!(!out.contains("Secret"), "leaked Secret in {fmt:?}: {out}");
        assert!(
            contains_redacted_marker(&out, fmt),
            "missing [REDACTED] in {fmt:?}: {out}"
        );
    }
}

#[test]
fn test_r4_csv_unquoted_quote_and_closed_brace_before_quoted_field() {
    let bad_csvs: &[&[u8]] = &[
        br#"col1=foo"bar,"<keyMaterial attr=""x/>"">Secret</keyMaterial>""#,
        br#"a"b,"<keyMaterial attr=""x/>"">Secret</keyMaterial>""#,
        b"C1,C2\r\n{foo},\"<keyMaterial attr=\"\"a/>\"\">MixedBraceCsvSecret</keyMaterial>\"\r\n",
        br#"col1,{"a":"{"},"<keyMaterial attr=""x/>"">Secret</keyMaterial>""#,
    ];
    for payload in bad_csvs {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "CSV quoted field leak bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let clean_csv = b"C1,C2\r\n{foo},\"<keyMaterial attr=\"\">\"\" />ok\"\r\n";
    assert_r4_clean_bytes(clean_csv).expect("clean CRLF CSV after {foo} must pass assert_r4_clean_bytes");
    assert_r4_clean_bytes(b"C1,C2\r\n{foo},\"<keyMaterial attr=\"\"\"\"/>ok\"\r\n")
        .expect("clean empty-attr CRLF CSV after {foo} must pass assert_r4_clean_bytes");
    assert_r4_clean_bytes(br#"col1,{"a":"{"},"<keyMaterial attr="">""/>ok""#)
        .expect("clean CSV after JSON object with { inside string must pass");
}

#[test]
fn test_r4_json_u0022_u0027_attr_quotes_and_escaped_slash() {
    let bad_u0022_u0027: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial attr=\u0022/\u003e\u0022\u003eSecret\u003c/keyMaterial\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0027/\u003e\u0027\u003eSecret\u003c/keyMaterial\u003e"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0022/\\u003e\\u0022\\u003eSecret\\u003c/keyMaterial\\u003e"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0027/\\u003e\\u0027\\u003eSecret\\u003c/keyMaterial\\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0022x">Secret\u003c/keyMaterial\u003e"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0027x">Secret\u003c/keyMaterial\u003e"}"#,
        br#"{"xml":"<keyMaterial attr=\"a\">Secret<\/keyMaterial>"}"#,
    ];
    for payload in bad_u0022_u0027 {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "\\u0022/\\u0027 or \\/ leak bypassed assert_r4_clean_bytes: {}",
            String::from_utf8_lossy(payload)
        );
    }

    let clean_payloads: &[&[u8]] = &[
        br#"{"xml":"\u003ckeyMaterial attr=\u0022\u003e\u0022/\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0027\u003e\u0027/\u003eok"}"#,
        br#"{"xml":"\u003ckeyMaterial attr=\u0022a\\\u0022/\u003eok"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0022\\u003e\\u0022/\\u003eok"}"#,
        br#"{"xml":"\\u003ckeyMaterial attr=\\u0027\\u003e\\u0027/\\u003eok"}"#,
        br#"{"xml":"<keyMaterial>[REDACTED]<\/keyMaterial>"}"#,
        br#"{"xml":"<keyMaterial attr=\"a\"\/>ok"}"#,
        br#"{"xml":"<keyMaterial\/>ok"}"#,
        br#"{"xml":"\u003ckeyMaterial\u003e[REDACTED]\u003c\/keyMaterial\u003e"}"#,
    ];
    for payload in clean_payloads {
        assert_r4_clean_bytes(payload).unwrap_or_else(|e| {
            panic!(
                "clean \\u0022/\\u0027/\\/ payload rejected {}: {e}",
                String::from_utf8_lossy(payload)
            )
        });
    }

    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    for raw_payload in [
        r#"body={"xml":"\u003ckeyMaterial attr=\u0022/\u003e\u0022\u003eBrokenU0022Secret\u003c/keyMaterial\u003e"#,
        r#"body={"xml":"\u003ckeyMaterial attr=\u0027/\u003e\u0027\u003eBrokenU0022Secret\u003c/keyMaterial\u003e"#,
    ] {
        let schema = TableSchema::new(
            "capture.http",
            "HTTP",
            vec![ColumnDef::new("payload", "Payload", ColumnType::Text)],
        );
        let data = TableData {
            schema,
            rows: vec![Row::new(1, vec![CellValue::Text(raw_payload.to_string())])],
            total_rows: 1,
        };
        for fmt in all_formats {
            let rendered = render_report(&data, fmt, &ReportOptions::default())
                .unwrap_or_else(|e| panic!("render_report({fmt:?}) failed for {raw_payload}: {e}"));
            let out = String::from_utf8_lossy(&rendered);
            assert!(!out.contains("BrokenU0022Secret"), "leaked secret in {fmt:?}: {out}");
            assert!(
                contains_redacted_marker(&out, fmt),
                "missing [REDACTED] in {fmt:?}: {out}"
            );
        }
    }
}

#[test]
fn test_r4_redaction_nested_data_items_header_list_and_hyphenated_keys() {
    let schema = TableSchema::new(
        "capture.http",
        "HTTP",
        vec![ColumnDef::new("url", "URL", ColumnType::Text)],
    );
    let row = Row::new(1, vec![CellValue::Text("https://example.com".to_string())]).with_detail_json(json!({
        "header_list": [
            {"name": "Authorization", "value": "Bearer HdrListSecret"},
            {"name": "User-Agent", "value": "net2rust-ua/4.0"}
        ],
        "headers": {
            "data": [
                {"name": "Authorization", "value": "Bearer NestedHdrArrSecret"},
                {"name": "Accept", "value": "application/json"}
            ],
            "items": [
                ["Authorization", "Bearer NestedTupleSecret"],
                ["Cookie", "theme=light; sid=NestedTupleCookieSecret"],
                ["User-Agent", "net2rust-item-ua/1.0"]
            ]
        },
        "headers-raw": "Authorization: Bearer HyphenHdrSecret\r\nUser-Agent: raw-ua/1.0"
    }));

    let data = TableData {
        schema,
        rows: vec![row],
        total_rows: 1,
    };
    let sanitized = sanitize_table_for_report(&data);
    let sanitized_str = serde_json::to_string(&sanitized.rows[0].detail_json).unwrap();
    for secret in [
        "HdrListSecret",
        "NestedHdrArrSecret",
        "NestedTupleSecret",
        "NestedTupleCookieSecret",
        "HyphenHdrSecret",
    ] {
        assert!(
            !sanitized_str.contains(secret),
            "leaked secret '{secret}' in: {sanitized_str}"
        );
    }
    assert!(sanitized_str.contains("net2rust-ua/4.0"));
    assert!(sanitized_str.contains("application/json"));
    assert!(sanitized_str.contains("net2rust-item-ua/1.0"));
    assert!(sanitized_str.contains("theme=light"));
    assert!(sanitized_str.contains("raw-ua/1.0"));
}

#[test]
fn test_r4_quote_mode_boundaries_newlines_tabs_pipes_and_single_bare_quote() {
    let bad_payloads: &[&[u8]] = &[
        // RawQuoteMode::Single bare `"` and TSV `\t`
        br#"{"a":"<keyMaterial attr='x">Secret</keyMaterial>' />"}"#,
        br#"{"a":"\u003ckeyMaterial attr='x"\u003eSingleBareSecret\u003c/keyMaterial\u003e' /\u003e"}"#,
        b"<keyMaterial attr='x\t>TsvSingleSecret</keyMaterial>\t' />",
        // RawQuoteMode::DoubleRaw TSV `\t`
        b"<keyMaterial attr=\"x\t>TsvDoubleSecret</keyMaterial>\t\" />",
        // RawQuoteMode::DoubleJson `\t`, `\n`, `\r`, Markdown `|`
        b"{\"a\":\"<keyMaterial attr=\\\"x\t>TsvDoubleJsonTabSecret</keyMaterial>\t\\\" />\"}",
        b"{\"a\":\"<keyMaterial attr=\\\"x\n>Secret</keyMaterial>\\\" />",
        b"{\"a\":\"<keyMaterial attr=\\\"x\r>Secret</keyMaterial>\\\" />",
        br#"| {"a":"<keyMaterial attr=\"x | >Secret</keyMaterial>\" />"} |"#,
        // RawQuoteMode::DoubleMarkdownJson unescaped `|`
        br#"| {"a":"<keyMaterial attr=\\"x | >Secret</keyMaterial>\\" />"} |"#,
        // RawQuoteMode::Single inside Markdown table cell with unescaped `|`
        br#"| {"a":"<keyMaterial attr='x | >Secret</keyMaterial>' />"} |"#,
        br#"| <keyMaterial attr='x | >Secret</keyMaterial>' /> |"#,
        br#"| <keyMaterial attr="x | >Secret</keyMaterial>" /> |"#,
        // DoubleCsvJson with raw newline / tab / bare quote
        b"\"{\"\"a\"\":\"\"<keyMaterial attr=\\\"\"x\n>Secret</keyMaterial>\\\"\" />\"\"}\"",
    ];
    for payload in bad_payloads {
        assert!(
            assert_r4_clean_bytes(payload).is_err(),
            "quote-mode boundary bypass was not caught: {}",
            String::from_utf8_lossy(payload)
        );
    }

    // Clean Markdown-escaped `\|` and JSON `\"` inside Single / DoubleJson / DoubleMarkdownJson must pass.
    let clean_payloads: &[&[u8]] = &[
        br#"{"a":"<keyMaterial attr='x\"y'/>ok"}"#,
        br#"{"a":"<keyMaterial attr=\"a|b\"/>ok"}"#,
        br#"| {"a":"<keyMaterial attr=\\"x \| >\\"/>ok"} |"#,
        br#"| {"a":"<keyMaterial attr='x \| >'/>ok"} |"#,
        br#"| <keyMaterial attr="x \| >"/>ok |"#,
    ];
    for payload in clean_payloads {
        assert_r4_clean_bytes(payload).unwrap_or_else(|e| {
            panic!(
                "clean boundary payload rejected {}: {e}",
                String::from_utf8_lossy(payload)
            )
        });
    }

    // Full 7-format render_report on NlBrokenSecret and SingleBareSecret must redact and verify cleanly.
    let all_formats = [
        ExportFormat::Csv,
        ExportFormat::Tsv,
        ExportFormat::Json,
        ExportFormat::Jsonl,
        ExportFormat::Html,
        ExportFormat::HtmlVertical,
        ExportFormat::Markdown,
    ];
    let cases = [
        (
            "NlBrokenSecret",
            "{\"a\":\"<keyMaterial attr=\\\"x\n>NlBrokenSecret</keyMaterial>\\\" />",
        ),
        (
            "SingleBareSecret",
            r#"{"a":"\u003ckeyMaterial attr='x"\u003eSingleBareSecret\u003c/keyMaterial\u003e' /\u003e"}"#,
        ),
        (
            "PrefixedNlBrokenSecret",
            "body={\"a\":\"<keyMaterial attr=\\\"x\n>PrefixedNlBrokenSecret</keyMaterial>\\\" />",
        ),
    ];
    for (secret, raw_cell) in cases {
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
fn test_r4_strict_escaped_markdown_cell_verification() {
    // (a) Valid strict-escaped Markdown cells pass format-specific and general byte verification.
    for valid_md in [
        b"| Payload |\n| :--- |\n| &lt;keyMaterial&gt;\\[REDACTED\\]&lt;/keyMaterial&gt; |\n".as_slice(),
        b"| Payload |\n| :--- |\n| &amp;lt;keyMaterial&amp;gt;\\[REDACTED\\]&amp;lt;/keyMaterial&amp;gt; |\n"
            .as_slice(),
    ] {
        assert_r4_clean_for_format(valid_md, ExportFormat::Markdown).unwrap();
        assert_r4_clean_bytes(valid_md).unwrap();
    }

    // (b) Unredacted strict-escaped Markdown cells fail closed.
    for leak_md in [
        b"| Payload |\n| :--- |\n| &lt;keyMaterial&gt;SECRET&lt;/keyMaterial&gt; |\n".as_slice(),
        b"| Payload |\n| :--- |\n| &amp;lt;keyMaterial&amp;gt;SECRET&amp;lt;/keyMaterial&amp;gt; |\n".as_slice(),
        b"| Payload |\n| :--- |\n| &lt;keyMaterial<br>&gt;SECRET&lt;/keyMaterial&gt; |\n".as_slice(),
    ] {
        assert!(assert_r4_clean_for_format(leak_md, ExportFormat::Markdown).is_err());
        assert!(assert_r4_clean_bytes(leak_md).is_err());
    }

    // (c) Malformed mixed escaping fails closed.
    let mixed_md = b"| Payload |\n| :--- |\n| <keyMaterial>\\[REDACTED\\]</keyMaterial> |\n";
    assert!(assert_r4_clean_for_format(mixed_md, ExportFormat::Markdown).is_err());
    assert!(assert_r4_clean_bytes(mixed_md).is_err());
}
