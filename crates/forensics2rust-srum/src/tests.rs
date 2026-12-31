#![allow(clippy::cast_possible_truncation)]

use std::io::Write;

use forensics2rust_core::{ForensicError, ForensicSource, QueryHelper};
use guap_table::{CellValue, TableError, TableProvider, TableQuery};

use crate::ese::compress::{DecompressOutcome, decompress_ese_value};
use crate::ese::page::PageFlags;
use crate::ese::{DatabaseState, EseDatabase, EseValue, JetColType, PageFormat};
use crate::fixtures::{
    SyntheticEseBuilder, build_record, build_synthetic_datastore_edb_bytes, build_synthetic_srudb_bytes,
    encode_ese_7bit_ascii, encode_ese_7bit_unicode, encode_ese_lz4, encode_ese_xpress_lz77, encode_utf16le_nul,
};
use crate::live::{classify_srum_io_error, default_live_srudb_path};
use crate::{
    SrumAppProvider, SrumDbProvider, SrumEnergyProvider, SrumNetProvider, all_providers, crate_info, domain_tools,
};

#[test]
fn srum_crate_skeleton_has_4_catalog_tools() {
    assert_eq!(crate_info().0, "forensics2rust-srum");
    assert_eq!(domain_tools().len(), 4);
}

#[test]
fn all_providers_returns_4_readonly_tools() {
    let src = ForensicSource::OfflineBytes(build_synthetic_srudb_bytes());
    let providers = all_providers(&src);
    assert_eq!(providers.len(), 4);
    let ids: Vec<&str> = providers.iter().map(|p| p.tool_id()).collect();
    assert_eq!(ids, vec!["srum.db", "srum.net", "srum.app", "srum.energy"]);
    for p in providers {
        assert!(p.is_read_only());
        assert!(!p.description().is_empty());
        assert!(!p.schema().columns.is_empty());
    }
}

#[test]
fn parses_synthetic_srudb_multipage_ese_and_id_map() {
    let bytes = build_synthetic_srudb_bytes();
    let db = EseDatabase::from_bytes(&bytes).expect("synthetic SRUDB.dat should parse");

    assert_eq!(db.header().page_size, 4096);
    assert_eq!(db.header().page_format, PageFormat::Small);
    assert!(db.header().checksum_valid);
    assert_eq!(db.header().database_state, DatabaseState::CleanShutdown);

    let names = db.table_names();
    assert!(names.iter().any(|n| n == "SruDbIdMapTable"));
    assert!(names.iter().any(|n| n == "{973F5D5C-1D90-4944-BE8E-24B94231A174}"));
    assert!(names.iter().any(|n| n == "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}"));
    assert!(names.iter().any(|n| n == "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}"));
    assert!(names.iter().any(|n| n == "{DD6636C4-8929-4683-974E-22C046A43763}"));

    // Multi-page net table (pgno 9 -> 10, 11) must return all 3 rows
    let net_tbl = db
        .read_table("{973F5D5C-1D90-4944-BE8E-24B94231A174}")
        .expect("net table");
    assert_eq!(net_tbl.rows.len(), 3);

    let id_map = crate::id_map::SruDbIdMap::from_ese(&db);
    assert_eq!(id_map.resolve_id(1), r"C:\Windows\System32\svchost.exe");
    assert!(
        id_map.resolve_id(2).ends_with(r"\worker.exe") && id_map.resolve_id(2).len() > 250,
        "LV path failed: {}",
        id_map.resolve_id(2)
    );
    assert_eq!(id_map.resolve_id(3), "Microsoft.Windows.Search_cw5n1h2txyewy");
    assert_eq!(id_map.resolve_id(4), "Microsoft.WindowsTerminal_8wekyb3d8bbwe!App");
    assert_eq!(id_map.resolve_id(5), "S-1-5-18");
    assert_eq!(id_map.resolve_id(6), "S-1-5-21-123456789-987654321-111111111-1001");
    assert_eq!(id_map.resolve_id(999), "IdIndex(999)");
}

#[test]
fn all_4_providers_support_guap_query_and_detail_payloads() {
    let src = ForensicSource::OfflineBytes(build_synthetic_srudb_bytes());

    // 1. srum.db (default + for_table)
    let db_prov = SrumDbProvider::new(src.clone());
    let db_res = QueryHelper::query_provider(
        &db_prov,
        None,
        Some("TableName=SruDbIdMapTable"),
        Some("RecordIndex:asc"),
        0,
        Some(10),
    )
    .expect("srum.db GuapQuery");
    assert_eq!(db_res.total_rows, 6);
    assert!(db_res.rows[0].detail_json.is_some());
    assert!(db_res.rows[0].raw_bytes.is_some());

    let db_specific = SrumDbProvider::for_table(src.clone(), "SruDbIdMapTable");
    assert!(db_specific.schema().columns.iter().any(|c| c.label == "IdBlob"));
    let spec_res = db_specific.query(&TableQuery::default()).expect("for_table query");
    assert_eq!(spec_res.total_rows, 6);

    // 2. srum.net
    let net_prov = SrumNetProvider::new(src.clone());
    let net_all = net_prov.query(&TableQuery::default()).expect("srum.net all");
    assert_eq!(net_all.total_rows, 3);
    assert!(
        net_all
            .rows
            .iter()
            .any(|r| r.cells[1] == CellValue::Text("IdIndex(999)".to_string()))
    );
    assert!(
        net_all
            .rows
            .iter()
            .any(|r| matches!(&r.cells[3], CellValue::Text(s) if s.contains("(Ethernet)")))
    );
    assert!(
        net_all
            .rows
            .iter()
            .any(|r| r.cells[0] == CellValue::Null && r.cells[1] == CellValue::Text("IdIndex(999)".to_string()))
    );

    let net_filtered = QueryHelper::query_provider(
        &net_prov,
        Some(vec!["AppId".to_string(), "BytesSent".to_string()]),
        Some("AppId icontains svchost"),
        Some("BytesSent:desc"),
        0,
        Some(1),
    )
    .expect("srum.net GuapQuery");
    assert_eq!(net_filtered.total_rows, 1);
    assert_eq!(net_filtered.rows[0].cells[1], CellValue::Bytes(1_048_576));

    // 3. srum.app
    let app_prov = SrumAppProvider::new(src.clone());
    let app_res = QueryHelper::query_provider(
        &app_prov,
        None,
        Some("CycleTime > 100000"),
        Some("CycleTime:desc"),
        0,
        Some(10),
    )
    .expect("srum.app GuapQuery");
    assert_eq!(app_res.total_rows, 1);
    assert_eq!(app_res.rows[0].cells[3], CellValue::Uint(750_000));
    assert_eq!(app_res.rows[0].cells[7], CellValue::Bytes(2560));
    assert_eq!(app_res.rows[0].cells[8], CellValue::Uint(350));

    // 4. srum.energy (both FEE4E14F and DD6636C4)
    let energy_prov = SrumEnergyProvider::new(src);
    let energy_all = QueryHelper::query_provider(&energy_prov, None, None, Some("Timestamp:desc"), 0, Some(10))
        .expect("srum.energy GuapQuery");
    assert_eq!(energy_all.total_rows, 2);
    assert!(energy_all.rows.iter().any(|r| r.cells[3] == CellValue::Uint(9000)));
    assert!(energy_all.rows.iter().any(|r| r.cells[7] == CellValue::Uint(3600)));
}

#[test]
fn parses_large_16k_datastore_edb_with_xpress_and_7bit_unicode() {
    let bytes = build_synthetic_datastore_edb_bytes();
    let db = EseDatabase::from_bytes(&bytes).expect("16KiB DataStore.edb should parse");

    assert_eq!(db.header().page_size, 16384);
    assert_eq!(db.header().page_format, PageFormat::Large);
    assert_eq!(db.header().database_state, DatabaseState::DirtyShutdown);
    assert!(
        db.warnings().iter().any(|w| w.message.contains("DirtyShutdown")),
        "expected DirtyShutdown warning"
    );

    let tbl = db.read_table("tbHistory").expect("tbHistory table");
    assert_eq!(tbl.rows.len(), 1);
    let row = &tbl.rows[0];
    assert_eq!(
        row.values.get("UpdateId"),
        Some(&EseValue::Guid("{12345678-cdab-01ef-2233-445566778899}".to_string()))
    );
    assert_eq!(
        row.values.get("ClientApplicationId"),
        Some(&EseValue::Text("MoUsoCoreWorker".to_string()))
    );
    assert_eq!(
        row.values.get("Title"),
        Some(&EseValue::Text(
            "2024-11 Cumulative Update for Windows 11 (KB5046633) - Cumulative Update".to_string()
        ))
    );
    assert_eq!(
        row.values.get("Description"),
        Some(&EseValue::Text(
            "Installs security and reliability improvements.".to_string()
        ))
    );

    let prov = SrumDbProvider::for_table(ForensicSource::OfflineBytes(bytes), "tbHistory");
    let data = prov.query(&TableQuery::default()).expect("srum.db on DataStore.edb");
    assert_eq!(data.total_rows, 1);
}

#[test]
fn compression_roundtrips_and_unknown_flag_fallback() {
    // 7-bit ASCII (lengths 1, 7, 8, 15)
    for text in [b"a".as_slice(), b"abcdefg", b"abcdefgh", b"0123456789abcde"] {
        let comp = encode_ese_7bit_ascii(text);
        let mut w = Vec::new();
        let res = decompress_ese_value(&comp, &mut w).expect("7-bit ASCII");
        assert_eq!(
            res,
            DecompressOutcome::Decompressed {
                bytes: text.to_vec(),
                is_utf16_expanded: false
            }
        );
    }

    // 7-bit Unicode (including low3=7 preserving 8th-char NUL terminator vs low3=0 stripping 7-bit padding)
    let u_comp = encode_ese_7bit_unicode(b"Hello");
    let mut w = Vec::new();
    let u_res = decompress_ese_value(&u_comp, &mut w).expect("7-bit Unicode");
    assert_eq!(
        u_res,
        DecompressOutcome::Decompressed {
            bytes: b"H\0e\0l\0l\0o\0".to_vec(),
            is_utf16_expanded: true
        }
    );
    let mut u8_nul = encode_ese_7bit_unicode(b"1234567\0");
    u8_nul[0] = 0x17;
    let u8_res = decompress_ese_value(&u8_nul, &mut w).expect("7-bit Unicode 0x17");
    assert_eq!(
        u8_res,
        DecompressOutcome::Decompressed {
            bytes: encode_utf16le_nul("1234567"),
            is_utf16_expanded: true
        }
    );
    let mut a8_nul = encode_ese_7bit_ascii(b"1234567\0");
    a8_nul[0] = 0x0F;
    let a8_res = decompress_ese_value(&a8_nul, &mut w).expect("7-bit ASCII 0x0F");
    assert_eq!(
        a8_res,
        DecompressOutcome::Decompressed {
            bytes: b"1234567\0".to_vec(),
            is_utf16_expanded: false
        }
    );

    // XPRESS LZ77 with literals, overlapping RLE, nibble lengths, and extended lengths
    let mut payload = Vec::new();
    payload.extend_from_slice(b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); // 40 'A's -> RLE + nibble length
    payload.extend_from_slice(b"Prefix-12345-Middle-");
    payload.extend_from_slice(&[b'Z'; 300]); // extended match length > 279!
    payload.extend_from_slice(b"-End-Prefix-12345-Middle-");
    let x_comp = encode_ese_xpress_lz77(&payload);
    let x_res = decompress_ese_value(&x_comp, &mut w).expect("XPRESS LZ77");
    assert_eq!(
        x_res,
        DecompressOutcome::Decompressed {
            bytes: payload,
            is_utf16_expanded: false
        }
    );

    // Unknown compression flag 0x30 -> Unsupported + warning
    let unk = vec![0x30, 0x01, 0x02, 0x03];
    let mut uw = Vec::new();
    let unk_res = decompress_ese_value(&unk, &mut uw).expect("unknown compression flag");
    assert_eq!(unk_res, DecompressOutcome::Unsupported { flag: 0x30 });
    assert_eq!(uw.len(), 1);
}

#[test]
fn recovers_from_backup_page_1_and_tolerates_bad_checksum() {
    let mut bytes = build_synthetic_srudb_bytes();
    // Corrupt page 0 signature + checksum while keeping page 1 backup intact
    bytes[0..8].fill(0xFF);
    let db = EseDatabase::from_bytes(&bytes).expect("backup page 1 should recover");
    assert!(db.header().recovered_from_backup_header);
    assert!(
        db.warnings().iter().any(|w| w.message.contains("backup page 1")),
        "expected backup recovery warning"
    );
    assert!(!db.table_names().is_empty());

    // Corrupt only checksum on page 0
    let mut bytes2 = build_synthetic_srudb_bytes();
    bytes2[0] ^= 0x5A;
    let db2 = EseDatabase::from_bytes(&bytes2).expect("checksum mismatch should warn, not fail");
    assert!(!db2.header().checksum_valid);
    assert!(db2.warnings().iter().any(|w| w.message.contains("checksum mismatch")));
}

#[test]
fn handles_template_table_legacy_record_and_all_jet_coltypes() {
    let mut b = SyntheticEseBuilder::new(4096);
    b.write_headers(3, 0x11);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    // Build MSysObjects with TemplateTable inheritance + legacy record table
    let mut rows = vec![
        // Template table (objid=10, pgno=5)
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&10i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"BaseTmpl"))],
            &[],
            false,
            true,
        ),
        // Template column: Bit (1)
        build_record(
            &[
                (1, Some(&10i32.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&1i32.to_le_bytes())),
                (4, Some(&1i32.to_le_bytes())),
                (5, Some(&1i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"FlagBit"))],
            &[],
            false,
            true,
        ),
        // Derived table (objid=20, pgno=6, TemplateTable="BaseTmpl")
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&20i32.to_le_bytes())),
                (4, Some(&6i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"DerivedTbl"))],
            &[(257, 0x00, b"BaseTmpl")],
            false,
            true,
        ),
    ];

    let extra_cols: Vec<(i32, i32, i32, i32, &str)> = vec![
        (2, 2, 1, 0, "ColU8"),
        (3, 3, 2, 0, "ColI16"),
        (4, 17, 2, 0, "ColU16"),
        (5, 14, 4, 0, "ColU32"),
        (6, 5, 8, 0, "ColCurrency"),
        (7, 6, 4, 0, "ColF32"),
        (8, 7, 8, 0, "ColF64"),
        (9, 13, 8, 0, "ColSlv"),
        (128, 10, 255, 1252, "ColCp1252"),
        (256, 9, 0, 0, "ColLegacyTag"),
    ];
    for (cid, ctyp, sz, cp, cname) in extra_cols {
        rows.push(build_record(
            &[
                (1, Some(&20i32.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&cp.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(cname.as_bytes()))],
            &[],
            false,
            true,
        ));
    }

    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = rows
        .into_iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("r{i:02}").into_bytes().into_boxed_slice());
            let v = Box::leak(r.into_boxed_slice());
            (0u8, 0usize, &*k, &*v)
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );

    b.write_leaf_page(
        5,
        10,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[],
    );

    // Legacy !NEW_RECORD_FORMAT data row on pgno 6
    let cp1252_bytes = [0x80u8, b' ', 0x93, b'H', b'i', 0x94]; // "€ “Hi”"
    let data_rec = build_record(
        &[
            (1, Some(&[1u8])), // inherited Bit
            (2, Some(&[42u8])),
            (3, Some(&(-123i16).to_le_bytes())),
            (4, Some(&500u16.to_le_bytes())),
            (5, Some(&99_999u32.to_le_bytes())),
            (6, Some(&(-777i64).to_le_bytes())),
            (7, Some(&1.5f32.to_le_bytes())),
            (8, Some(&2.25f64.to_le_bytes())),
            (9, None), // NULL fixed Slv
        ],
        &[(128, Some(&cp1252_bytes))],
        &[(256, 0x00, &[0xDE, 0xAD, 0xBE, 0xEF])],
        false,
        false, // legacy tagged format!
    );
    b.write_leaf_page(
        6,
        20,
        PageFlags::ROOT | PageFlags::LEAF, // no NEW_RECORD_FORMAT
        0,
        0,
        &[],
        &[(0, 0, b"k", &data_rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("template + legacy db");
    let tbl = db.read_table("DerivedTbl").expect("DerivedTbl");
    assert_eq!(tbl.rows.len(), 1);
    let r = &tbl.rows[0].values;
    assert_eq!(r.get("FlagBit"), Some(&EseValue::Bool(true)));
    assert_eq!(r.get("ColU8"), Some(&EseValue::U8(42)));
    assert_eq!(r.get("ColI16"), Some(&EseValue::I16(-123)));
    assert_eq!(r.get("ColU16"), Some(&EseValue::U16(500)));
    assert_eq!(r.get("ColU32"), Some(&EseValue::U32(99_999)));
    assert_eq!(r.get("ColCurrency"), Some(&EseValue::I64(-777)));
    assert_eq!(r.get("ColF32"), Some(&EseValue::F32(1.5)));
    assert_eq!(r.get("ColF64"), Some(&EseValue::F64(2.25)));
    assert_eq!(r.get("ColSlv"), Some(&EseValue::Null));
    assert_eq!(r.get("ColCp1252"), Some(&EseValue::Text("€ “Hi”".to_string())));
    assert_eq!(
        r.get("ColLegacyTag"),
        Some(&EseValue::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]))
    );
    assert_eq!(JetColType::from_u16(99), JetColType::Unknown(99));
}

#[test]
fn corrupted_truncated_and_cyclic_btree_fail_gracefully() {
    // 1. Empty / truncated
    assert!(EseDatabase::from_bytes(&[]).is_err());
    assert!(EseDatabase::from_bytes(&[0u8; 512]).is_err());

    // 2. Bad magic
    let mut bad_magic = vec![0u8; 4096 * 4];
    bad_magic[4..8].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    assert!(EseDatabase::from_bytes(&bad_magic).is_err());

    // 3. Invalid page size (1234)
    let mut bad_ps = build_synthetic_srudb_bytes();
    bad_ps[0xEC..0xF0].copy_from_slice(&1234u32.to_le_bytes());
    bad_ps[4096 + 0xEC..4096 + 0xF0].copy_from_slice(&1234u32.to_le_bytes());
    assert!(EseDatabase::from_bytes(&bad_ps).is_err());

    // 4. B-tree cycle (pgno 4 branch points to pgno 5, pgno 5 branch points back to pgno 4)
    let mut b = SyntheticEseBuilder::new(4096);
    b.write_headers(3, 0x17);
    b.write_branch_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::PARENT | PageFlags::NEW_RECORD_FORMAT,
        &[(b"a", 5)],
    );
    b.write_branch_page(5, 2, PageFlags::PARENT | PageFlags::NEW_RECORD_FORMAT, &[(b"b", 4)]);
    let cycle_db = EseDatabase::from_bytes(&b.build()).expect("cycle guard must terminate cleanly");
    assert!(
        cycle_db.warnings().iter().any(|w| w.message.contains("cycle detected")),
        "expected cycle detection warning"
    );

    // 5. B-tree depth > MAX_BTREE_DEPTH (64) returns Err
    let mut deep = SyntheticEseBuilder::new(4096);
    deep.write_headers(3, 0x17);
    for pg in 4..=70u32 {
        let flags = if pg == 4 {
            PageFlags::ROOT | PageFlags::PARENT | PageFlags::NEW_RECORD_FORMAT
        } else {
            PageFlags::PARENT | PageFlags::NEW_RECORD_FORMAT
        };
        deep.write_branch_page(pg, 2, flags, &[(b"k", pg + 1)]);
    }
    let err = EseDatabase::from_bytes(&deep.build())
        .err()
        .expect("depth > 64 must error");
    assert!(matches!(err, ForensicError::Parse { .. }));

    // 6. Truncated SID blob in SruDbIdMapTable does not panic
    let decoded = crate::id_map::decode_sid_blob(&[1, 2, 0, 0]);
    assert!(decoded.starts_with("0x"));
}

#[test]
fn open_from_temp_file_and_error_classification() {
    let bytes = build_synthetic_srudb_bytes();
    let mut tmp = tempfile::NamedTempFile::new().expect("temp file");
    tmp.write_all(&bytes).expect("write");

    let db = EseDatabase::open(tmp.path()).expect("open temp SRUDB.dat");
    assert_eq!(db.header().page_size, 4096);

    let prov = SrumNetProvider::new(ForensicSource::OfflinePath(tmp.path().to_path_buf()));
    let res = prov.query(&TableQuery::default()).expect("query from path");
    assert_eq!(res.total_rows, 3);

    // Error classification checks for Win32 error codes 2, 3, 5, 1314, 32, 33
    assert!(matches!(
        classify_srum_io_error("SRUDB.dat", std::io::Error::from_raw_os_error(2)),
        ForensicError::NotFound(_)
    ));
    assert!(matches!(
        classify_srum_io_error("SRUDB.dat", std::io::Error::from_raw_os_error(3)),
        ForensicError::NotFound(_)
    ));
    assert!(matches!(
        classify_srum_io_error("SRUDB.dat", std::io::Error::from_raw_os_error(5)),
        ForensicError::PermissionDenied { .. }
    ));
    assert!(matches!(
        classify_srum_io_error("SRUDB.dat", std::io::Error::from_raw_os_error(1314)),
        ForensicError::PermissionDenied { .. }
    ));

    let err32 = classify_srum_io_error("SRUDB.dat", std::io::Error::from_raw_os_error(32));
    assert!(err32.to_string().contains("Diagnostic Policy Service (DPS)"));
    let err33 = classify_srum_io_error("SRUDB.dat", std::io::Error::from_raw_os_error(33));
    assert!(err33.to_string().contains("VSS"));

    // Live source check (never panics; either reads elevated or returns clean TableError::Provider)
    assert!(default_live_srudb_path().ends_with("SRUDB.dat"));
    let live_prov = SrumNetProvider::new(ForensicSource::Live);
    match live_prov.query(&TableQuery::default()) {
        Ok(_) => {}
        Err(TableError::Provider(msg)) => assert!(!msg.is_empty()),
        Err(other) => panic!("unexpected error variant for Live SRUM query: {other}"),
    }
}

#[test]
fn lz4_0x38_and_0x01_wrapper_roundtrip_and_bounds_errors() {
    // 1. 0x01 uncompressed wrapper
    let raw_incompressible = vec![0x01u8, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42];
    let mut w = Vec::new();
    let res = decompress_ese_value(&raw_incompressible, &mut w).expect("0x01 wrapper");
    assert_eq!(
        res,
        DecompressOutcome::Decompressed {
            bytes: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x42],
            is_utf16_expanded: false,
        }
    );
    assert!(w.is_empty());

    // 2. 0x38 LZ4 with literals, overlapping RLE (offset=1, offset=3), extended lit & match lengths
    let mut payload = Vec::new();
    payload.extend_from_slice(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ_0123456789_"); // lit_len > 15
    payload.extend_from_slice(&[b'R'; 300]); // overlapping RLE offset=1, match_len > 270
    payload.extend_from_slice(b"XYZXYZXYZXYZXYZXYZXYZ"); // overlapping RLE offset=3
    payload.extend_from_slice(b"-TailLiterals12345");
    let lz4 = encode_ese_lz4(&payload);
    assert_eq!(lz4[0], 0x38);
    let out = decompress_ese_value(&lz4, &mut w).expect("0x38 LZ4 roundtrip");
    assert_eq!(
        out,
        DecompressOutcome::Decompressed {
            bytes: payload.clone(),
            is_utf16_expanded: false,
        }
    );
    assert!(w.is_empty());

    // Also test non-zero lower 3 bits on 0x38..=0x3F (e.g., 0x3A)
    let mut lz4_3a = lz4;
    lz4_3a[0] = 0x3A;
    let out_3a = decompress_ese_value(&lz4_3a, &mut w).expect("0x3A LZ4 roundtrip");
    assert_eq!(
        out_3a,
        DecompressOutcome::Decompressed {
            bytes: payload,
            is_utf16_expanded: false,
        }
    );

    // 3. Adversarial malformed 0x38 LZ4 payloads must return Err, never panic
    // Too short for header
    assert!(decompress_ese_value(&[0x38, 0x05], &mut w).is_err());
    // Zero offset
    assert!(decompress_ese_value(&[0x38, 0x08, 0x00, 0x40, b'A', b'B', b'C', b'D', 0x00, 0x00], &mut w).is_err());
    // Offset > out.len()
    assert!(decompress_ese_value(&[0x38, 0x08, 0x00, 0x20, b'A', b'B', 0x05, 0x00], &mut w).is_err());
    // Truncated literals
    assert!(decompress_ese_value(&[0x38, 0x08, 0x00, 0x80, b'A', b'B'], &mut w).is_err());
    // Uncompressed length mismatch (truncated stream)
    assert!(decompress_ese_value(&[0x38, 0x20, 0x00, 0x30, b'A', b'B', b'C'], &mut w).is_err());
    // Match exceeds declared uncompressed length
    assert!(decompress_ese_value(&[0x38, 0x04, 0x00, 0x11, b'A', 0x01, 0x00], &mut w).is_err());
}

#[test]
fn separated_lv_per_chunk_compression_flags_0x1000_and_corrupt_fallback() {
    let mut b = SyntheticEseBuilder::new(4096);
    b.write_headers(3, 0x17);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    // Helper for MSysObjects column row with explicit Flags
    let make_col = |tid: i32, cid: i32, ctyp: i32, sz: i32, flags: i32, cp: i32, name: &str| {
        build_record(
            &[
                (1, Some(&tid.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&flags.to_le_bytes())),
                (7, Some(&cp.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(name.as_bytes()))],
            &[],
            false,
            true,
        )
    };

    let msys_rows = [
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&10i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"LvTest"))],
            &[],
            false,
            true,
        ),
        build_record(
            &[
                (1, Some(&10i32.to_le_bytes())),
                (2, Some(&4i16.to_le_bytes())),
                (3, Some(&4i32.to_le_bytes())),
                (4, Some(&6i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"LV"))],
            &[],
            false,
            true,
        ),
        make_col(10, 1, 4, 4, 0, 0, "RowId"),
        make_col(10, 256, 11, 0, 0x1000, 0, "MultiLz4Bin"),
        make_col(10, 257, 12, 0, 0x1000, 1200, "Multi7BitUniText"),
        make_col(10, 258, 12, 0, 0x1000, 1200, "UncompressedWithFlag"),
        make_col(10, 259, 11, 0, 0x1000, 0, "CorruptLvBin"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("m{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );

    // Build LV chunks on pgno=6:
    // lid=1: 2 chunks compressed individually (chunk 0: 0x38 LZ4, chunk 1: 0x01 wrapper)
    let part_a = b"AAAAAAAAAAAA_Chunk0_LZ4_Data_".repeat(4);
    let part_b = b"_Chunk1_Raw_0x01_Data";
    let chunk1_a = encode_ese_lz4(&part_a);
    let mut chunk1_b = vec![0x01u8];
    chunk1_b.extend_from_slice(part_b);
    let mut expected_bin = part_a.clone();
    expected_bin.extend_from_slice(part_b);

    // lid=2: 2 chunks of 7-bit Unicode with 0x13 and 0x16 header bytes
    let mut chunk2_a = encode_ese_7bit_unicode(b"FirstChunk ");
    chunk2_a[0] = 0x13;
    let mut chunk2_b = encode_ese_7bit_unicode(b"SecondChunk");
    chunk2_b[0] = 0x16;

    // lid=3: legitimately uncompressed UTF-16LE text inside a col with 0x1000 flag (starts with '0'=0x30)
    let raw_utf16 = encode_utf16le_nul("0-Uncompressed-Text");

    // lid=4: corrupted XPRESS inside separated LV (must warn and preserve raw binary without aborting)
    let corrupt_xpress = vec![0x18u8, 0x80, 0x00, 0x00, 0x00];

    b.write_lv_page(
        6,
        10,
        &[
            (1, 0, &chunk1_a),
            (1, part_a.len() as u32, &chunk1_b),
            (2, 0, &chunk2_a),
            (2, 22, &chunk2_b),
            (3, 0, &raw_utf16),
            (4, 0, &corrupt_xpress),
        ],
    );

    // Record has TAGFLD_HEADER 0x04 (fSeparated ONLY, fCompressed=0x02 NOT set!)
    let rec = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[
            (256, 0x04, &1u32.to_le_bytes()),
            (257, 0x04, &2u32.to_le_bytes()),
            (258, 0x04, &3u32.to_le_bytes()),
            (259, 0x04, &4u32.to_le_bytes()),
        ],
        false,
        true,
    );
    b.write_leaf_page(
        5,
        10,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("LV db");
    let tbl = db
        .read_table("LvTest")
        .expect("read_table must not abort on corrupt LV");
    assert_eq!(tbl.rows.len(), 1);
    let r = &tbl.rows[0].values;
    assert_eq!(r.get("MultiLz4Bin"), Some(&EseValue::Binary(expected_bin)));
    assert_eq!(
        r.get("Multi7BitUniText"),
        Some(&EseValue::Text("FirstChunk SecondChunk".to_string()))
    );
    assert_eq!(
        r.get("UncompressedWithFlag"),
        Some(&EseValue::Text("0-Uncompressed-Text".to_string()))
    );
    assert_eq!(r.get("CorruptLvBin"), Some(&EseValue::Binary(corrupt_xpress)));
}

#[test]
fn msysobjects_template_table_fid_130_and_fderived_tag_collision() {
    let mut b = SyntheticEseBuilder::new(4096);
    b.write_headers(3, 0x17);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    let make_col = |tid: i32, cid: i32, ctyp: i32, sz: i32, off: i16, cp: i32, name: &str| {
        build_record(
            &[
                (1, Some(&tid.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&cp.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&off.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(name.as_bytes()))],
            &[],
            false,
            true,
        )
    };

    let msys_rows = [
        // BaseTemplate (objid=10, pgno=5)
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&10i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"BaseTemplate"))],
            &[],
            false,
            true,
        ),
        make_col(10, 1, 4, 4, 4, 0, "AutoId"),
        make_col(10, 2, 15, 8, 8, 0, "CreatedAt"),
        make_col(10, 256, 12, 0, 0, 1252, "TmplTag"),
        // DerivedTable (objid=20, pgno=6) with TemplateTable in variable col id=130!
        // Also has CallbackDependencies in tagged col id=257 (must NOT be misread as TemplateTable!)
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&20i32.to_le_bytes())),
                (4, Some(&6i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"DerivedTable")), (129, None), (130, Some(b"BaseTemplate"))],
            &[(257, 0x00, b"CallbackDepBinary")],
            false,
            true,
        ),
        make_col(20, 3, 1, 1, 16, 0, "FlagBit"),
        make_col(20, 256, 12, 0, 0, 1252, "OwnTag"), // Same fid=256 as TmplTag!
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("t{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );
    b.write_leaf_page(
        5,
        10,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[],
    );

    // Build data record manually with fDerived (0x8000) on TmplTag (fid=256) and !fDerived on OwnTag (fid=256)
    let mut data_rec = build_record(
        &[
            (1, Some(&77i32.to_le_bytes())),
            (2, Some(&999_999i64.to_le_bytes())),
            (3, Some(&[1u8])),
        ],
        &[],
        &[],
        false,
        true,
    );
    // Append NewRecordFormat TAGFLD directory with 2 entries: OwnTag (fid=256, off=8) & TmplTag (fid=256, off=14 | 0x8000)
    data_rec.extend_from_slice(&256u16.to_le_bytes());
    data_rec.extend_from_slice(&8u16.to_le_bytes());
    data_rec.extend_from_slice(&256u16.to_le_bytes());
    data_rec.extend_from_slice(&(14u16 | 0x8000).to_le_bytes());
    data_rec.extend_from_slice(b"OwnVal"); // 6 bytes (8..14)
    data_rec.extend_from_slice(b"TmplVal"); // 7 bytes (14..21)

    b.write_leaf_page(
        6,
        20,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"d0", &data_rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("template fid 130 db");
    let schema = db.table_schema("DerivedTable").expect("DerivedTable schema");
    assert_eq!(schema.template_table.as_deref(), Some("BaseTemplate"));

    let tbl = db.read_table("DerivedTable").expect("read DerivedTable");
    assert_eq!(tbl.rows.len(), 1);
    let r = &tbl.rows[0].values;
    assert_eq!(r.get("AutoId"), Some(&EseValue::I32(77)));
    assert_eq!(r.get("CreatedAt"), Some(&EseValue::I64(999_999)));
    assert_eq!(r.get("FlagBit"), Some(&EseValue::Bool(true)));
    assert_eq!(r.get("OwnTag"), Some(&EseValue::Text("OwnVal".to_string())));
    assert_eq!(r.get("TmplTag"), Some(&EseValue::Text("TmplVal".to_string())));
}

#[test]
fn tagfld_fnull_0x20_and_find_col_ci_skips_null() {
    // Build a DB with {DD6636C4-...} where TimeStamp is tagged with fNull (0x20)
    // and ConnectStartTime has a valid FILETIME; SrumEnergyProvider must fall back to ConnectStartTime.
    let mut b = SyntheticEseBuilder::new(4096);
    b.write_headers(3, 0x17);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    let make_col = |tid: i32, cid: i32, ctyp: i32, sz: i32, name: &str| {
        build_record(
            &[
                (1, Some(&tid.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(name.as_bytes()))],
            &[],
            false,
            true,
        )
    };

    let msys_rows = [
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&50i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"{DD6636C4-8929-4683-974E-22C046A43763}"))],
            &[],
            false,
            true,
        ),
        make_col(50, 1, 15, 8, "ConnectStartTime"),
        make_col(50, 2, 4, 4, "ConnectedTime"),
        make_col(50, 256, 8, 8, "TimeStamp"),
        make_col(50, 257, 10, 255, "TaggedNullText"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("e{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );

    let ft_valid: i64 = 133_751_856_000_000_000;
    let conn_rec = build_record(
        &[(1, Some(&ft_valid.to_le_bytes())), (2, Some(&4200i32.to_le_bytes()))],
        &[],
        &[(256, 0x20, &[]), (257, 0x20, &[])], // TAGFLD_HEADER fNull (0x20)
        false,
        true,
    );
    b.write_leaf_page(
        5,
        50,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"c0", &conn_rec)],
    );

    let db_bytes = b.build();
    let db = EseDatabase::from_bytes(&db_bytes).expect("fNull db");
    let tbl = db
        .read_table("{DD6636C4-8929-4683-974E-22C046A43763}")
        .expect("read DD6636C4");
    assert_eq!(tbl.rows[0].values.get("TimeStamp"), Some(&EseValue::Null));
    assert_eq!(tbl.rows[0].values.get("TaggedNullText"), Some(&EseValue::Null));

    // SrumEnergyProvider must skip TimeStamp=Null and fall back to ConnectStartTime!
    let prov = SrumEnergyProvider::new(ForensicSource::OfflineBytes(db_bytes));
    let res = prov.query(&TableQuery::default()).expect("srum.energy query");
    assert_eq!(res.total_rows, 1);
    assert!(
        matches!(res.rows[0].cells[0], CellValue::Timestamp(_)),
        "expected Timestamp fallback from ConnectStartTime, got {:?}",
        res.rows[0].cells[0]
    );
    assert_eq!(res.rows[0].cells[7], CellValue::Uint(4200));
}

pub(super) fn encode_multi_value_payload(elements: &[&[u8]]) -> Vec<u8> {
    let header_len = elements.len() * 2;
    let mut out = Vec::new();
    let mut cur = header_len;
    for elem in elements {
        out.extend_from_slice(&(cur as u16).to_le_bytes());
        cur += elem.len();
    }
    for elem in elements {
        out.extend_from_slice(elem);
    }
    out
}

#[test]
fn multi_value_longtext_mixed_7bit_unicode_and_raw_utf16_and_twovalues() {
    let mut b = SyntheticEseBuilder::new(16384);
    b.write_headers(3, 0x66BC);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    let make_col = |tid: i32, cid: i32, ctyp: i32, sz: i32, flags: i32, cp: i32, name: &str| {
        build_record(
            &[
                (1, Some(&tid.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&flags.to_le_bytes())),
                (7, Some(&cp.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(name.as_bytes()))],
            &[],
            true,
            true,
        )
    };

    let msys_rows = [
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&10i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"tbHistory"))],
            &[],
            true,
            true,
        ),
        make_col(10, 1, 4, 4, 0, 0, "RowId"),
        // fid=262 LongText cp=1200 flags=0x1008 (Compressed | MultiValued)
        make_col(10, 262, 12, 0, 0x1008, 1200, "Categories"),
        // fid=263 LongText cp=1200 flags=0x1008 (fTwoValues test)
        make_col(10, 263, 12, 0, 0x1008, 1200, "TwoCategories"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("m{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );

    // Element 0: 7-bit Unicode (0x14 header) "Windows 10\0"
    let mut e0 = encode_ese_7bit_unicode(b"Windows 10\0");
    e0[0] = 0x14;
    // Element 1: uncompressed UTF-16LE "Windows 10 LTSB"
    let e1 = encode_utf16le_nul("Windows 10 LTSB");
    // Element 2: uncompressed UTF-16LE starting with '<' (0x3C, collides with 0x38 LZ4 header!)
    let e2 = encode_utf16le_nul("<Security>");
    // Element 3: uncompressed UTF-16LE starting with \u{0001} (0x01, collides with 0x01 wrapper!)
    let e3 = encode_utf16le_nul("\u{0001}Tag");
    let mv_categories = encode_multi_value_payload(&[&e0, &e1, &e2, &e3]);

    // fTwoValues (0x18 = fMultiValues | fTwoValues, + 0x02 fCompressed = 0x1A)
    let tv0 = encode_ese_7bit_unicode(b"Alpha");
    let tv1 = encode_utf16le_nul("Beta");
    let mut tv_payload = Vec::new();
    tv_payload.push(tv0.len() as u8);
    tv_payload.extend_from_slice(&tv0);
    tv_payload.extend_from_slice(&tv1);

    let rec = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(262, 0x0A, &mv_categories), (263, 0x1A, &tv_payload)],
        true,
        true,
    );
    b.write_leaf_page(
        5,
        10,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("multi-value db");
    let tbl = db.read_table("tbHistory").expect("tbHistory");
    assert_eq!(tbl.rows.len(), 1);
    assert_eq!(
        tbl.rows[0].values.get("Categories"),
        Some(&EseValue::Text(
            "Windows 10; Windows 10 LTSB; <Security>; \u{0001}Tag".to_string()
        ))
    );
    assert_eq!(
        tbl.rows[0].values.get("TwoCategories"),
        Some(&EseValue::Text("Alpha; Beta".to_string()))
    );
}

#[test]
fn multi_value_guid_server_ref_format() {
    let mut b = SyntheticEseBuilder::new(16384);
    b.write_headers(3, 0x66BC);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    let make_col = |tid: i32, cid: i32, ctyp: i32, sz: i32, flags: i32, name: &str| {
        build_record(
            &[
                (1, Some(&tid.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&flags.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(name.as_bytes()))],
            &[],
            true,
            true,
        )
    };

    let msys_rows = [
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&20i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"tbUpdates"))],
            &[],
            true,
            true,
        ),
        make_col(20, 1, 4, 4, 0, "RowId"),
        make_col(20, 273, 16, 16, 0x08, "ServerRef"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("u{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );

    let g1: [u8; 16] = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00,
    ];
    let g2: [u8; 16] = [
        0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0x11, 0x22,
    ];
    let mv_guids = encode_multi_value_payload(&[&g1, &g2]);
    assert_eq!(mv_guids.len(), 36);
    assert_eq!(&mv_guids[0..4], &[0x04, 0x00, 0x14, 0x00]);

    let single_guid = encode_multi_value_payload(&[&g1]);

    let r0 = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(273, 0x08, &mv_guids)],
        true,
        true,
    );
    let r1 = build_record(
        &[(1, Some(&2i32.to_le_bytes()))],
        &[],
        &[(273, 0x08, &single_guid)],
        true,
        true,
    );
    b.write_leaf_page(
        5,
        20,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &r0), (0, 0, b"r1", &r1)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("multi-value guid db");
    let tbl = db.read_table("tbUpdates").expect("tbUpdates");
    assert_eq!(tbl.rows.len(), 2);
    assert_eq!(
        tbl.rows[0].values.get("ServerRef"),
        Some(&EseValue::Text(
            "{44332211-6655-8877-99aa-bbccddeeff00}; {ddccbbaa-2211-4433-5566-778899001122}".to_string()
        ))
    );
    assert_eq!(
        tbl.rows[1].values.get("ServerRef"),
        Some(&EseValue::Guid("{44332211-6655-8877-99aa-bbccddeeff00}".to_string()))
    );
}

#[test]
fn separated_lv_combined_with_multi_value_decodes_cleanly() {
    let mut b = SyntheticEseBuilder::new(4096);
    b.write_headers(3, 0x17);
    let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
    b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
    b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

    let make_col = |tid: i32, cid: i32, ctyp: i32, sz: i32, flags: i32, cp: i32, name: &str| {
        build_record(
            &[
                (1, Some(&tid.to_le_bytes())),
                (2, Some(&2i16.to_le_bytes())),
                (3, Some(&cid.to_le_bytes())),
                (4, Some(&ctyp.to_le_bytes())),
                (5, Some(&sz.to_le_bytes())),
                (6, Some(&flags.to_le_bytes())),
                (7, Some(&cp.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(name.as_bytes()))],
            &[],
            false,
            true,
        )
    };

    let msys_rows = [
        build_record(
            &[
                (1, Some(&1i32.to_le_bytes())),
                (2, Some(&1i16.to_le_bytes())),
                (3, Some(&30i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"SepMvTable"))],
            &[],
            false,
            true,
        ),
        build_record(
            &[
                (1, Some(&30i32.to_le_bytes())),
                (2, Some(&4i16.to_le_bytes())),
                (3, Some(&4i32.to_le_bytes())),
                (4, Some(&6i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"LV"))],
            &[],
            false,
            true,
        ),
        make_col(30, 1, 4, 4, 0, 0, "RowId"),
        make_col(30, 256, 12, 0, 0x1008, 1200, "SepCategories"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("s{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        4,
        2,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &msys_tags,
    );

    // Build separated multi-value buffer starting with off0=0x08 (4 elements!) so we also prove
    // LV resolution does NOT misinterpret off0=0x08 as a 7-bit ASCII compression header!
    // Per authentic ESENT semantics, only elem[0] may be compressed inline; elem[1+] are raw.
    let e0 = encode_ese_lz4(&encode_utf16le_nul("First-Long-LZ4-Element-Repeated-Repeated"));
    let e1 = encode_utf16le_nul("Second");
    let e2 = encode_utf16le_nul("Third");
    let e3 = encode_utf16le_nul("Fourth");
    let mv_buf = encode_multi_value_payload(&[&e0, &e1, &e2, &e3]);
    let split = mv_buf.len() / 2;

    b.write_lv_page(6, 30, &[(1, 0, &mv_buf[..split]), (1, split as u32, &mv_buf[split..])]);

    // TAGFLD_HEADER: 0x04 (is_separated) | 0x08 (is_multi_value) | 0x02 (is_compressed) = 0x0E
    let rec = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(256, 0x0E, &1u32.to_le_bytes())],
        false,
        true,
    );
    b.write_leaf_page(
        5,
        30,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("sep+mv db");
    let tbl = db.read_table("SepMvTable").expect("SepMvTable");
    assert_eq!(tbl.rows.len(), 1);
    assert_eq!(
        tbl.rows[0].values.get("SepCategories"),
        Some(&EseValue::Text(
            "First-Long-LZ4-Element-Repeated-Repeated; Second; Third; Fourth".to_string()
        ))
    );
}

#[test]
fn malformed_multi_value_offset_arrays_warn_and_recover_without_panic() {
    use std::collections::BTreeMap;

    use crate::ese::catalog::EseColumnSchema;
    use crate::ese::lv::LongValueIndex;
    use crate::ese::record::{ParsedRecord, TaggedField};
    use crate::ese::value::decode_column_value;

    let col = EseColumnSchema {
        id: 262,
        name: "Categories".to_string(),
        col_type: JetColType::LongText,
        max_size: 0,
        flags: 0x1008,
        codepage: 1200,
        record_offset: None,
        is_derived: false,
    };
    let lv_index = LongValueIndex::empty();

    let malformed_cases: Vec<Vec<u8>> = vec![
        vec![],                                   // empty (< 2 bytes)
        vec![0x02],                               // 1 byte (< 2 bytes)
        vec![0x00, 0x00, 0x41, 0x00],             // off_0 < 2
        vec![0x03, 0x00, 0x41, 0x00],             // odd off_0
        vec![0x08, 0x00, 0x08, 0x00],             // off_0 > len
        vec![0x04, 0x00, 0x02, 0x00, 0x41, 0x00], // non-monotonic (off_1=2 < off_0=4)
        vec![0x04, 0x00, 0x20, 0x00, 0x41, 0x00], // off_1 > len
    ];

    for payload in malformed_cases {
        let rec = ParsedRecord {
            fixed: BTreeMap::new(),
            variable: BTreeMap::new(),
            tagged: vec![TaggedField {
                fid: 262,
                data: payload.clone(),
                is_compressed: true,
                is_separated: false,
                is_multi_value: true,
                is_two_values: false,
                is_null: false,
                is_derived: false,
            }],
        };
        let mut warnings = Vec::new();
        let val =
            decode_column_value(&col, &rec, &lv_index, &mut warnings).expect("malformed multi-value must not abort");
        assert_eq!(val, EseValue::Binary(payload));
        assert_eq!(
            warnings.len(),
            1,
            "expected DiagnosticWarning for malformed offset array"
        );
    }

    // Malformed fTwoValues (len0 out of bounds) must also warn and preserve raw binary
    let two_rec = ParsedRecord {
        fixed: BTreeMap::new(),
        variable: BTreeMap::new(),
        tagged: vec![TaggedField {
            fid: 262,
            data: vec![0x50, 0x41, 0x00],
            is_compressed: false,
            is_separated: false,
            is_multi_value: true,
            is_two_values: true,
            is_null: false,
            is_derived: false,
        }],
    };
    let mut tw_warnings = Vec::new();
    let tw_val =
        decode_column_value(&col, &two_rec, &lv_index, &mut tw_warnings).expect("malformed fTwoValues must not abort");
    assert_eq!(tw_val, EseValue::Binary(vec![0x50, 0x41, 0x00]));
    assert_eq!(tw_warnings.len(), 1);
}

#[forbid(unsafe_code)]
mod lv_multivalue;
