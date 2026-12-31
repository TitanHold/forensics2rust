#![allow(clippy::cast_possible_truncation)]

use super::*;

fn encode_multi_value_payload_with_sep(elements: &[(&[u8], bool)]) -> Vec<u8> {
    let header_len = elements.len() * 2;
    let mut out = Vec::new();
    let mut cur = header_len;
    for &(elem, is_sep) in elements {
        let word = (cur as u16) | if is_sep { 0x8000 } else { 0 };
        out.extend_from_slice(&word.to_le_bytes());
        cur += elem.len();
    }
    for &(elem, _) in elements {
        out.extend_from_slice(elem);
    }
    out
}

fn make_lv_root_value(ref_count: u32, ul_size: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&ref_count.to_le_bytes());
    out[4..8].copy_from_slice(&ul_size.to_le_bytes());
    out
}

fn make_lv_chunk_key_8(lid64: u64, offset: u32) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0..8].copy_from_slice(&lid64.to_be_bytes());
    out[8..12].copy_from_slice(&offset.to_be_bytes());
    out
}

fn make_lv_chunk_key_4(lid32: u32, offset: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&lid32.to_be_bytes());
    out[4..8].copy_from_slice(&offset.to_be_bytes());
    out
}

#[test]
fn multi_value_per_element_0x8000_separated_and_mixed_inline() {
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
                (3, Some(&40i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"MvSepTable"))],
            &[],
            true,
            true,
        ),
        build_record(
            &[
                (1, Some(&40i32.to_le_bytes())),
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
            true,
            true,
        ),
        make_col(40, 1, 4, 4, 0, 0, "RowId"),
        make_col(40, 262, 12, 0, 0x1008, 1200, "MvSeparatedText"),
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

    // 8-byte LIDs matching real esent.dll (`[03, 00, 00, 80, 00, 00, 00, 80]` etc.)
    let lid1: u64 = 0x8000_0000_8000_0003;
    let lid2: u64 = 0x8000_0000_8000_0004;
    let lid3: u64 = 0x8000_0000_8000_0005;
    let lid_mix: u64 = 0x8000_0000_8000_000C;

    // LID 1: multi-chunk compressed LV (chunk 0: 0x38 LZ4, chunk 1: 0x14 7-bit Unicode)
    let lv1_p0: Vec<u8> = "SepMV0-Repeated-"
        .repeat(20)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let lv1_c0 = encode_ese_lz4(&lv1_p0);
    let mut lv1_c1 = encode_ese_7bit_unicode(b"-Tail0\0");
    lv1_c1[0] = 0x14;
    let lv1_ul_size = (lv1_p0.len() + 14) as u32;

    // LID 2: uncompressed UTF-16LE starting with '<' (0x3C) with exact ulSize == chunk.len()
    let lv2_raw = encode_utf16le_nul("<SepMV1-RawUtf16>");
    let lv2_ul_size = lv2_raw.len() as u32;

    // LID 3: 0x01-wrapped uncompressed UTF-16LE (`chunk.len() == ulSize + 1`)
    let lv3_raw = encode_utf16le_nul("SepMV2-Wrapped01");
    let mut lv3_wrapped = vec![0x01u8];
    lv3_wrapped.extend_from_slice(&lv3_raw);
    let lv3_ul_size = lv3_raw.len() as u32;

    // LID mix: multi-chunk compressed LV for mixed inline+sep+inline row
    let mix_p0: Vec<u8> = "SepMiddle-5-"
        .repeat(16)
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let mix_c0 = encode_ese_lz4(&mix_p0);
    let mut mix_c1 = encode_ese_7bit_unicode(b"-End\0");
    mix_c1[0] = 0x12;
    let mix_ul_size = (mix_p0.len() + 10) as u32;

    let lv_entries: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (lid1.to_be_bytes().to_vec(), make_lv_root_value(1, lv1_ul_size).to_vec()),
        (make_lv_chunk_key_8(lid1, 0).to_vec(), lv1_c0),
        (make_lv_chunk_key_8(lid1, lv1_p0.len() as u32).to_vec(), lv1_c1),
        (lid2.to_be_bytes().to_vec(), make_lv_root_value(1, lv2_ul_size).to_vec()),
        (make_lv_chunk_key_8(lid2, 0).to_vec(), lv2_raw),
        (lid3.to_be_bytes().to_vec(), make_lv_root_value(1, lv3_ul_size).to_vec()),
        (make_lv_chunk_key_8(lid3, 0).to_vec(), lv3_wrapped),
        (
            lid_mix.to_be_bytes().to_vec(),
            make_lv_root_value(1, mix_ul_size).to_vec(),
        ),
        (make_lv_chunk_key_8(lid_mix, 0).to_vec(), mix_c0),
        (make_lv_chunk_key_8(lid_mix, mix_p0.len() as u32).to_vec(), mix_c1),
    ];
    let lv_refs: Vec<(&[u8], &[u8])> = lv_entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    b.write_raw_lv_page(6, 40, &lv_refs);

    // Row 0: all-separated [06, 80, 0e, 80, 16, 80, ...] with outer TAGFLD_HEADER = 0x08 (fMultiValues only)
    let mv_all_sep = encode_multi_value_payload_with_sep(&[
        (&lid1.to_le_bytes(), true),
        (&lid2.to_le_bytes(), true),
        (&lid3.to_le_bytes(), true),
    ]);
    assert_eq!(&mv_all_sep[0..6], &[0x06, 0x80, 0x0E, 0x80, 0x16, 0x80]);

    // Row 1: mixed inline (7-bit Unicode) + 0x8000-separated (LID) + inline (raw UTF-16LE starting with '<')
    let mut inline_first = encode_ese_7bit_unicode(b"InlineFirst-5");
    inline_first[0] = 0x12;
    let inline_last = encode_utf16le_nul("<InlineLast-5>");
    let mv_mixed = encode_multi_value_payload_with_sep(&[
        (&inline_first, false),
        (&lid_mix.to_le_bytes(), true),
        (&inline_last, false),
    ]);
    assert_eq!(mv_mixed[0..2], [0x06, 0x00]);
    assert_eq!(mv_mixed[3], 0x80);
    assert_eq!(mv_mixed[5], 0x00);

    let r0 = build_record(
        &[(1, Some(&0i32.to_le_bytes()))],
        &[],
        &[(262, 0x08, &mv_all_sep)],
        true,
        true,
    );
    let r1 = build_record(
        &[(1, Some(&5i32.to_le_bytes()))],
        &[],
        &[(262, 0x0A, &mv_mixed)],
        true,
        true,
    );
    b.write_leaf_page(
        5,
        40,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &r0), (0, 0, b"r1", &r1)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("mv sep db");
    let tbl = db.read_table("MvSepTable").expect("MvSepTable");
    assert_eq!(tbl.rows.len(), 2);

    let expected_r0 = format!(
        "{}-Tail0; <SepMV1-RawUtf16>; SepMV2-Wrapped01",
        "SepMV0-Repeated-".repeat(20)
    );
    assert_eq!(
        tbl.rows[0].values.get("MvSeparatedText"),
        Some(&EseValue::Text(expected_r0))
    );

    let expected_r1 = format!("InlineFirst-5; {}-End; <InlineLast-5>", "SepMiddle-5-".repeat(16));
    assert_eq!(
        tbl.rows[1].values.get("MvSeparatedText"),
        Some(&EseValue::Text(expected_r1))
    );
}

#[test]
fn uncompressed_lv_chunks_with_compression_magic_first_bytes_preserve_exact_bytes() {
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
            &[(128, Some(b"LvSpanTable"))],
            &[],
            true,
            true,
        ),
        build_record(
            &[
                (1, Some(&50i32.to_le_bytes())),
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
            true,
            true,
        ),
        make_col(50, 1, 4, 4, 0, "RowId"),
        // col.flags & 0x1000 (compressed), separated with tagged_compressed = false
        make_col(50, 256, 11, 0, 0x1000, "Blob"),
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

    // Build uncompressed single-chunk 8-byte LIDs starting with 0x01, 0x0A, 0x15, 0x38
    let make_blob = |lead: u8, len: usize| -> Vec<u8> {
        let mut v = vec![lead];
        for i in 1..len {
            v.push(((i * 37 + usize::from(lead)) & 0xFF) as u8);
        }
        v
    };
    let single_01 = make_blob(0x01, 300);
    let single_0a = make_blob(0x0A, 300);
    let single_15 = make_blob(0x15, 300);
    let single_38 = make_blob(0x38, 300);

    // Multi-chunk 8-byte LID: chunk 0 = 0x38-compressed (4050 bytes logical), chunk 1 = uncompressed 0x0A (358 bytes)
    let mc_p0 = vec![0x42u8; 4050];
    let mc_c0 = encode_ese_lz4(&mc_p0);
    assert!(mc_c0.len() < 4050);
    let mc_p1 = make_blob(0x0A, 358);
    let mut mc_expected = mc_p0.clone();
    mc_expected.extend_from_slice(&mc_p1);
    let mc_ul_size = mc_expected.len() as u32;

    // 0x01-wrapped chunk (`chunk.len() == ulSize + 1`)
    let wrapped_payload = make_blob(0x99, 250);
    let mut wrapped_chunk = vec![0x01u8];
    wrapped_chunk.extend_from_slice(&wrapped_payload);

    // 4-byte LID with 8-byte chunk data (key.len()==8, data.len()==8) to verify sizes_4 vs sizes_8 isolation
    let lid4: u32 = 100;
    let lid4_chunk = [0x15, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11];

    let lid_01: u64 = 1;
    let lid_0a: u64 = 2;
    let lid_15: u64 = 3;
    let lid_38: u64 = 4;
    let lid_mc: u64 = 5;
    let lid_wrap: u64 = 6;

    let lv_entries: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (lid_01.to_be_bytes().to_vec(), make_lv_root_value(1, 300).to_vec()),
        (make_lv_chunk_key_8(lid_01, 0).to_vec(), single_01.clone()),
        (lid_0a.to_be_bytes().to_vec(), make_lv_root_value(1, 300).to_vec()),
        (make_lv_chunk_key_8(lid_0a, 0).to_vec(), single_0a.clone()),
        (lid_15.to_be_bytes().to_vec(), make_lv_root_value(1, 300).to_vec()),
        (make_lv_chunk_key_8(lid_15, 0).to_vec(), single_15.clone()),
        (lid_38.to_be_bytes().to_vec(), make_lv_root_value(1, 300).to_vec()),
        (make_lv_chunk_key_8(lid_38, 0).to_vec(), single_38.clone()),
        (
            lid_mc.to_be_bytes().to_vec(),
            make_lv_root_value(1, mc_ul_size).to_vec(),
        ),
        (make_lv_chunk_key_8(lid_mc, 0).to_vec(), mc_c0),
        (make_lv_chunk_key_8(lid_mc, 4050).to_vec(), mc_p1),
        (lid_wrap.to_be_bytes().to_vec(), make_lv_root_value(1, 250).to_vec()),
        (make_lv_chunk_key_8(lid_wrap, 0).to_vec(), wrapped_chunk),
        // 4-byte LID root (ulSize = 8) + 8-byte chunk
        (lid4.to_be_bytes().to_vec(), make_lv_root_value(1, 8).to_vec()),
        (make_lv_chunk_key_4(lid4, 0).to_vec(), lid4_chunk.to_vec()),
    ];
    let lv_refs: Vec<(&[u8], &[u8])> = lv_entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    b.write_raw_lv_page(6, 50, &lv_refs);

    let recs: Vec<Vec<u8>> = [
        (0i32, lid_01.to_le_bytes().as_slice()),
        (1, &lid_0a.to_le_bytes()),
        (2, &lid_15.to_le_bytes()),
        (3, &lid_38.to_le_bytes()),
        (4, &lid_mc.to_le_bytes()),
        (5, &lid_wrap.to_le_bytes()),
        (6, &lid4.to_le_bytes()),
    ]
    .iter()
    .map(|(rid, lid_b)| build_record(&[(1, Some(&rid.to_le_bytes()))], &[], &[(256, 0x04, lid_b)], true, true))
    .collect();
    let rec_tags: Vec<(u8, usize, &[u8], &[u8])> = recs
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("r{i:02}").into_bytes().into_boxed_slice());
            (0u8, 0usize, &*k, r.as_slice())
        })
        .collect();
    b.write_leaf_page(
        5,
        50,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &rec_tags,
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("lv span db");
    let tbl = db.read_table("LvSpanTable").expect("LvSpanTable");
    assert_eq!(tbl.rows.len(), 7);
    assert_eq!(tbl.rows[0].values.get("Blob"), Some(&EseValue::Binary(single_01)));
    assert_eq!(tbl.rows[1].values.get("Blob"), Some(&EseValue::Binary(single_0a)));
    assert_eq!(tbl.rows[2].values.get("Blob"), Some(&EseValue::Binary(single_15)));
    assert_eq!(tbl.rows[3].values.get("Blob"), Some(&EseValue::Binary(single_38)));
    assert_eq!(tbl.rows[4].values.get("Blob"), Some(&EseValue::Binary(mc_expected)));
    assert_eq!(tbl.rows[5].values.get("Blob"), Some(&EseValue::Binary(wrapped_payload)));
    assert_eq!(
        tbl.rows[6].values.get("Blob"),
        Some(&EseValue::Binary(lid4_chunk.to_vec()))
    );
}

#[test]
fn malformed_0x8000_multi_value_and_missing_lid_warn_gracefully() {
    use std::collections::BTreeMap;

    use crate::ese::catalog::EseColumnSchema;
    use crate::ese::lv::LongValueIndex;
    use crate::ese::record::{ParsedRecord, TaggedField};
    use crate::ese::value::decode_column_value;

    let col = EseColumnSchema {
        id: 262,
        name: "MvSep".to_string(),
        col_type: JetColType::LongText,
        max_size: 0,
        flags: 0x1008,
        codepage: 1200,
        record_offset: None,
        is_derived: false,
    };
    let lv_index = LongValueIndex::empty();

    let bad_arrays: Vec<Vec<u8>> = vec![
        // Non-monotonic masked offsets: off0=4|0x8000, off1=2|0x8000
        vec![0x04, 0x80, 0x02, 0x80, 0x01, 0x00, 0x00, 0x00],
        // Out-of-bounds masked off1=0x0020|0x8000 > len=8
        vec![0x04, 0x80, 0x20, 0x80, 0x01, 0x00, 0x00, 0x00],
        // Out-of-bounds masked off0=0x0010|0x8000 > len=4
        vec![0x10, 0x80, 0x01, 0x00],
    ];
    for payload in bad_arrays {
        let rec = ParsedRecord {
            fixed: BTreeMap::new(),
            variable: BTreeMap::new(),
            tagged: vec![TaggedField {
                fid: 262,
                data: payload.clone(),
                is_compressed: false,
                is_separated: false,
                is_multi_value: true,
                is_two_values: false,
                is_null: false,
                is_derived: false,
            }],
        };
        let mut w = Vec::new();
        let val = decode_column_value(&col, &rec, &lv_index, &mut w).expect("bad 0x8000 array must not abort");
        assert_eq!(val, EseValue::Binary(payload));
        assert_eq!(w.len(), 1);
    }

    // Missing LID in a single 0x8000-separated element warns and preserves LID bytes
    let missing_lid = [0x99u8, 0x00, 0x00, 0x00];
    let single_sep_missing = encode_multi_value_payload_with_sep(&[(&missing_lid, true)]);
    let rec_missing = ParsedRecord {
        fixed: BTreeMap::new(),
        variable: BTreeMap::new(),
        tagged: vec![TaggedField {
            fid: 262,
            data: single_sep_missing,
            is_compressed: false,
            is_separated: false,
            is_multi_value: true,
            is_two_values: false,
            is_null: false,
            is_derived: false,
        }],
    };
    let mut mw = Vec::new();
    let mval = decode_column_value(&col, &rec_missing, &lv_index, &mut mw).expect("missing LID must not abort");
    assert_eq!(mval, EseValue::Binary(missing_lid.to_vec()));
    assert_eq!(mw.len(), 1);

    // Invalid LID length (2 bytes) in mixed inline + 0x8000-separated warns without losing inline element
    let inline_ok = encode_utf16le_nul("Ok");
    let bad_lid = [0xAAu8, 0xBB];
    let mixed_bad = encode_multi_value_payload_with_sep(&[(&inline_ok, false), (&bad_lid, true)]);
    let rec_mixed_bad = ParsedRecord {
        fixed: BTreeMap::new(),
        variable: BTreeMap::new(),
        tagged: vec![TaggedField {
            fid: 262,
            data: mixed_bad,
            is_compressed: false,
            is_separated: false,
            is_multi_value: true,
            is_two_values: false,
            is_null: false,
            is_derived: false,
        }],
    };
    let mut bw = Vec::new();
    let bval = decode_column_value(&col, &rec_mixed_bad, &lv_index, &mut bw).expect("bad LID len must not abort");
    assert_eq!(bval, EseValue::Text("Ok; 0xaabb".to_string()));
    assert_eq!(bw.len(), 1);

    // Single-char UTF-16LE "<\0" ([0x3C, 0x00, 0x00, 0x00]) in cp=1200 compressed MV must not be dropped
    let lt_nul = [0x3Cu8, 0x00, 0x00, 0x00];
    let a_nul = [0x41u8, 0x00, 0x00, 0x00];
    let mv_lt = encode_multi_value_payload(&[&lt_nul, &a_nul]);
    let rec_lt = ParsedRecord {
        fixed: BTreeMap::new(),
        variable: BTreeMap::new(),
        tagged: vec![TaggedField {
            fid: 262,
            data: mv_lt,
            is_compressed: true,
            is_separated: false,
            is_multi_value: true,
            is_two_values: false,
            is_null: false,
            is_derived: false,
        }],
    };
    let mut ltw = Vec::new();
    let lt_val = decode_column_value(&col, &rec_lt, &lv_index, &mut ltw).expect("lt_nul must not abort");
    assert_eq!(lt_val, EseValue::Text("<; A".to_string()));
    assert!(ltw.is_empty());
}

#[test]
fn large_32k_8byte_lid_high_word_does_not_collide_with_4byte_chunk_keys() {
    let mut b = SyntheticEseBuilder::new(32768);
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
                (3, Some(&60i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"Lv8CollisionTable"))],
            &[],
            true,
            true,
        ),
        build_record(
            &[
                (1, Some(&60i32.to_le_bytes())),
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
            true,
            true,
        ),
        make_col(60, 1, 4, 4, 0, "RowId"),
        make_col(60, 256, 11, 0, 0, "Payload"),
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

    let lid_a: u64 = 1;
    let lid_b: u64 = 0x0000_0001_0000_0002;
    let payload_a = b"HELLO_LID_ONE_PAYLOAD_123456".to_vec();
    let payload_b = b"HIGH_WORD_LID_TWO_PAYLOAD_7890".to_vec();

    let lv_entries: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            lid_a.to_be_bytes().to_vec(),
            make_lv_root_value(1, payload_a.len() as u32).to_vec(),
        ),
        (make_lv_chunk_key_8(lid_a, 0).to_vec(), payload_a.clone()),
        (
            lid_b.to_be_bytes().to_vec(),
            make_lv_root_value(1, payload_b.len() as u32).to_vec(),
        ),
        (make_lv_chunk_key_8(lid_b, 0).to_vec(), payload_b.clone()),
    ];
    let lv_refs: Vec<(&[u8], &[u8])> = lv_entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
    b.write_raw_lv_page(6, 60, &lv_refs);

    let r0 = build_record(
        &[(1, Some(&0i32.to_le_bytes()))],
        &[],
        &[(256, 0x04, &lid_a.to_le_bytes())],
        true,
        true,
    );
    let r1 = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(256, 0x04, &lid_b.to_le_bytes())],
        true,
        true,
    );
    b.write_leaf_page(
        5,
        60,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &r0), (0, 0, b"r1", &r1)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("32KiB LV collision db");
    assert_eq!(db.header().page_size, 32768);
    assert_eq!(db.header().page_format, PageFormat::Large);

    let tbl = db.read_table("Lv8CollisionTable").expect("Lv8CollisionTable");
    assert_eq!(tbl.rows.len(), 2);
    assert_eq!(tbl.rows[0].values.get("Payload"), Some(&EseValue::Binary(payload_a)));
    assert_eq!(tbl.rows[1].values.get("Payload"), Some(&EseValue::Binary(payload_b)));
}

fn capture_tracing_warnings<R>(f: impl FnOnce() -> R) -> (R, Vec<String>) {
    use std::sync::{Arc, Mutex};
    use tracing::field::{Field, Visit};
    use tracing::span::{Attributes, Id, Record};
    use tracing::{Event, Level, Metadata, Subscriber};

    struct MsgVisitor(String);
    impl Visit for MsgVisitor {
        fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
        fn record_str(&mut self, field: &Field, value: &str) {
            if field.name() == "message" {
                self.0 = value.to_string();
            }
        }
    }

    struct WarnCollector(Arc<Mutex<Vec<String>>>);
    impl Subscriber for WarnCollector {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            metadata.level() <= &Level::WARN
        }
        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, event: &Event<'_>) {
            if event.metadata().level() == &Level::WARN {
                let mut v = MsgVisitor(String::new());
                event.record(&mut v);
                self.0.lock().expect("lock").push(v.0);
            }
        }
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

    let msgs = Arc::new(Mutex::new(Vec::new()));
    let subscriber = WarnCollector(Arc::clone(&msgs));
    let res = tracing::subscriber::with_default(subscriber, f);
    let captured = msgs.lock().expect("lock").clone();
    (res, captured)
}

#[test]
fn inline_multivalue_longbinary_decompression_gating() {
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
                (3, Some(&70i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"tbFiles"))],
            &[],
            true,
            true,
        ),
        make_col(70, 1, 4, 4, 0, 0, "RowId"),
        // fid=260 LongBinary flags=0x1008 (Compressed | MultiValued)
        make_col(70, 260, 11, 0, 0x1008, 0, "Urls"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("f{i:02}").into_bytes().into_boxed_slice());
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

    // Row 0: tagged.is_compressed == false (TAGFLD 0x08) with elements starting with 0x18 (XPRESS-like) and 0x01
    let r0_e0 = [0xB4u8, 0xF4, 0x82, 0x11, 0x22];
    let r0_e1 = [0x18u8, 0xF9, 0x71, 0x79, 0xAA, 0xBB, 0xCC];
    let r0_e2 = [0x01u8, 0xAA, 0xBB, 0xCC, 0xDD];
    let r0_e3 = [0x0Fu8, 0xC1, 0x60, 0x30, 0x18];
    let r0_mv = encode_multi_value_payload(&[&r0_e0, &r0_e1, &r0_e2, &r0_e3]);
    let rec0 = build_record(
        &[(1, Some(&0i32.to_le_bytes()))],
        &[],
        &[(260, 0x08, &r0_mv)],
        true,
        true,
    );

    // Row 1: tagged.is_compressed == true (TAGFLD 0x0A), elem[0] compressed (7-bit ASCII), elem[1+] start with 0x01 and 0x0F
    let r1_plain0 = b"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    let r1_e0 = encode_ese_7bit_ascii(r1_plain0);
    let r1_e1 = [0x01u8, 0xAA, 0xBB, 0xCC, 0xDD];
    let r1_e2 = [0x0Fu8, 0xC1, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x83];
    let r1_e3 = [0x18u8, 0x80, 0x00, 0x00, 0x00];
    let r1_mv = encode_multi_value_payload(&[&r1_e0, &r1_e1, &r1_e2, &r1_e3]);
    let rec1 = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(260, 0x0A, &r1_mv)],
        true,
        true,
    );

    // Row 2: tagged.is_compressed == true (TAGFLD 0x0A), elem[0] LZ4 (0x38), elem[1] starts with 0x38
    let r2_plain0 = b"RepeatedPayload_RepeatedPayload_RepeatedPayload";
    let r2_e0 = encode_ese_lz4(r2_plain0);
    let r2_e1 = [0x38u8, 0x05, 0x00, 0x10, 0xFF];
    let r2_mv = encode_multi_value_payload(&[&r2_e0, &r2_e1]);
    let rec2 = build_record(
        &[(1, Some(&2i32.to_le_bytes()))],
        &[],
        &[(260, 0x0A, &r2_mv)],
        true,
        true,
    );

    b.write_leaf_page(
        5,
        70,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &rec0), (0, 0, b"r1", &rec1), (0, 0, b"r2", &rec2)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("tbFiles db");
    let (tbl_res, warns) = capture_tracing_warnings(|| db.read_table("tbFiles"));
    let tbl = tbl_res.expect("read tbFiles");
    assert!(warns.is_empty(), "expected 0 warnings, got: {warns:?}");
    assert_eq!(tbl.rows.len(), 3);

    let expected_r0 = format!(
        "{}; {}; {}; {}",
        EseValue::Binary(r0_e0.to_vec()).display_compact(),
        EseValue::Binary(r0_e1.to_vec()).display_compact(),
        EseValue::Binary(r0_e2.to_vec()).display_compact(),
        EseValue::Binary(r0_e3.to_vec()).display_compact(),
    );
    assert_eq!(tbl.rows[0].values.get("Urls"), Some(&EseValue::Text(expected_r0)));

    let expected_r1 = format!(
        "{}; {}; {}; {}",
        EseValue::Binary(r1_plain0.to_vec()).display_compact(),
        EseValue::Binary(r1_e1.to_vec()).display_compact(),
        EseValue::Binary(r1_e2.to_vec()).display_compact(),
        EseValue::Binary(r1_e3.to_vec()).display_compact(),
    );
    assert_eq!(tbl.rows[1].values.get("Urls"), Some(&EseValue::Text(expected_r1)));

    let expected_r2 = format!(
        "{}; {}",
        EseValue::Binary(r2_plain0.to_vec()).display_compact(),
        EseValue::Binary(r2_e1.to_vec()).display_compact(),
    );
    assert_eq!(tbl.rows[2].values.get("Urls"), Some(&EseValue::Text(expected_r2)));
}

#[test]
fn twovalues_0x10_decompression_gating_matches_esent() {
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
                (3, Some(&80i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"TwoValTbl"))],
            &[],
            true,
            true,
        ),
        make_col(80, 1, 4, 4, 0, 0, "RowId"),
        make_col(80, 256, 9, 255, 0x08, 0, "TwoBin"),
        make_col(80, 257, 10, 255, 0x08, 1200, "TwoTxt"),
        make_col(80, 258, 11, 0, 0x1008, 0, "TwoCompBin"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("v{i:02}").into_bytes().into_boxed_slice());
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

    let encode_two = |a: &[u8], b_val: &[u8]| -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + a.len() + b_val.len());
        out.push(a.len() as u8);
        out.extend_from_slice(a);
        out.extend_from_slice(b_val);
        out
    };

    let bin_a = [0x01u8, 0xAA, 0xBB];
    let bin_b = [0x18u8, 0xF9, 0x71, 0x79];
    let tv_bin = encode_two(&bin_a, &bin_b);

    let txt_a = [0x41u8, 0x00]; // "A"
    let txt_b = [0x01u8, 0x00, 0x42, 0x00]; // "\u{0001}B"
    let tv_txt = encode_two(&txt_a, &txt_b);

    let comp_plain = b"HelloTwoValues";
    let comp_a = encode_ese_7bit_ascii(comp_plain);
    let comp_b = [0x01u8, 0xDE, 0xAD, 0xBE, 0xEF];
    let tv_comp = encode_two(&comp_a, &comp_b);

    let rec = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(256, 0x18, &tv_bin), (257, 0x18, &tv_txt), (258, 0x1A, &tv_comp)],
        true,
        true,
    );
    b.write_leaf_page(
        5,
        80,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("TwoValTbl db");
    let (tbl_res, warns) = capture_tracing_warnings(|| db.read_table("TwoValTbl"));
    let tbl = tbl_res.expect("read TwoValTbl");
    assert!(warns.is_empty(), "expected 0 warnings, got: {warns:?}");
    assert_eq!(tbl.rows.len(), 1);

    let r = &tbl.rows[0].values;
    assert_eq!(
        r.get("TwoBin"),
        Some(&EseValue::Text(format!(
            "{}; {}",
            EseValue::Binary(bin_a.to_vec()).display_compact(),
            EseValue::Binary(bin_b.to_vec()).display_compact(),
        )))
    );
    assert_eq!(r.get("TwoTxt"), Some(&EseValue::Text("A; \u{0001}B".to_string())));
    assert_eq!(
        r.get("TwoCompBin"),
        Some(&EseValue::Text(format!(
            "{}; {}",
            EseValue::Binary(comp_plain.to_vec()).display_compact(),
            EseValue::Binary(comp_b.to_vec()).display_compact(),
        )))
    );
}

#[test]
fn versioned_single_zero_byte_tombstone_skipped_cleanly_while_corrupt_warns() {
    use crate::ese::page::TagFlags;

    for page_size in [4096u32, 16384u32] {
        let large = page_size >= 16384;
        let mut b = SyntheticEseBuilder::new(page_size);
        b.write_headers(3, if large { 0x66BC } else { 0x17 });
        let space_flags = PageFlags::ROOT | PageFlags::LEAF | PageFlags::SPACE_TREE;
        b.write_leaf_page(2, 1, space_flags, 0, 0, &[], &[]);
        b.write_leaf_page(3, 1, space_flags, 0, 0, &[], &[]);

        let msys_rows = [
            build_record(
                &[
                    (1, Some(&1i32.to_le_bytes())),
                    (2, Some(&1i16.to_le_bytes())),
                    (3, Some(&90i32.to_le_bytes())),
                    (4, Some(&5i32.to_le_bytes())),
                    (5, Some(&0i32.to_le_bytes())),
                    (6, Some(&0i32.to_le_bytes())),
                    (7, Some(&0i32.to_le_bytes())),
                    (8, Some(&[0u8])),
                    (9, Some(&0i16.to_le_bytes())),
                    (10, Some(&0i32.to_le_bytes())),
                    (11, Some(&0u16.to_le_bytes())),
                ],
                &[(128, Some(b"TombstoneTbl"))],
                &[],
                large,
                true,
            ),
            build_record(
                &[
                    (1, Some(&90i32.to_le_bytes())),
                    (2, Some(&2i16.to_le_bytes())),
                    (3, Some(&1i32.to_le_bytes())),
                    (4, Some(&4i32.to_le_bytes())),
                    (5, Some(&4i32.to_le_bytes())),
                    (6, Some(&0i32.to_le_bytes())),
                    (7, Some(&0i32.to_le_bytes())),
                    (8, Some(&[0u8])),
                    (9, Some(&0i16.to_le_bytes())),
                    (10, Some(&0i32.to_le_bytes())),
                    (11, Some(&0u16.to_le_bytes())),
                ],
                &[(128, Some(b"RowId"))],
                &[],
                large,
                true,
            ),
            // Second table with ONLY valid row + versioned [0x00] tombstone -> 0 warnings
            build_record(
                &[
                    (1, Some(&1i32.to_le_bytes())),
                    (2, Some(&1i16.to_le_bytes())),
                    (3, Some(&91i32.to_le_bytes())),
                    (4, Some(&6i32.to_le_bytes())),
                    (5, Some(&0i32.to_le_bytes())),
                    (6, Some(&0i32.to_le_bytes())),
                    (7, Some(&0i32.to_le_bytes())),
                    (8, Some(&[0u8])),
                    (9, Some(&0i16.to_le_bytes())),
                    (10, Some(&0i32.to_le_bytes())),
                    (11, Some(&0u16.to_le_bytes())),
                ],
                &[(128, Some(b"CleanTombstoneTbl"))],
                &[],
                large,
                true,
            ),
            build_record(
                &[
                    (1, Some(&91i32.to_le_bytes())),
                    (2, Some(&2i16.to_le_bytes())),
                    (3, Some(&1i32.to_le_bytes())),
                    (4, Some(&4i32.to_le_bytes())),
                    (5, Some(&4i32.to_le_bytes())),
                    (6, Some(&0i32.to_le_bytes())),
                    (7, Some(&0i32.to_le_bytes())),
                    (8, Some(&[0u8])),
                    (9, Some(&0i16.to_le_bytes())),
                    (10, Some(&0i32.to_le_bytes())),
                    (11, Some(&0u16.to_le_bytes())),
                ],
                &[(128, Some(b"RowId"))],
                &[],
                large,
                true,
            ),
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

        let valid_rec = build_record(&[(1, Some(&42i32.to_le_bytes()))], &[], &[], large, true);
        let ver_flags = TagFlags::VERSION | TagFlags::DERIVED;
        b.write_leaf_page(
            5,
            90,
            PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
            0,
            0,
            &[],
            &[
                (ver_flags, 0, b"del0", &[0x00]),
                (0, 0, b"bad1", &[0xDE, 0xAD]),
                (0, 0, b"ok2", &valid_rec),
            ],
        );
        b.write_leaf_page(
            6,
            91,
            PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
            0,
            0,
            &[],
            &[(ver_flags, 0, b"del0", &[0x00]), (0, 0, b"ok1", &valid_rec)],
        );

        let db = EseDatabase::from_bytes(&b.build()).expect("tombstone db");

        let (tbl_res, warns) = capture_tracing_warnings(|| db.read_table("TombstoneTbl"));
        let tbl = tbl_res.expect("read TombstoneTbl");
        assert_eq!(tbl.rows.len(), 1);
        assert_eq!(tbl.rows[0].values.get("RowId"), Some(&EseValue::I32(42)));
        assert_eq!(
            warns.len(),
            1,
            "expected exactly 1 warning for non-versioned corrupt record at page_size={page_size}, got: {warns:?}"
        );
        assert!(warns[0].contains("skipping malformed record"));

        let (clean_res, clean_warns) = capture_tracing_warnings(|| db.read_table("CleanTombstoneTbl"));
        let clean_tbl = clean_res.expect("read CleanTombstoneTbl");
        assert_eq!(clean_tbl.rows.len(), 1);
        assert_eq!(clean_tbl.rows[0].values.get("RowId"), Some(&EseValue::I32(42)));
        assert!(
            clean_warns.is_empty(),
            "expected 0 warnings on CleanTombstoneTbl at page_size={page_size}, got: {clean_warns:?}"
        );
    }
}

#[test]
fn mixed_4byte_and_8byte_lid_with_8byte_chunk_and_collision_resolves_exact() {
    for page_size in [4096u32, 8192u32, 32768u32] {
        let large = page_size >= 16384;
        let mut b = SyntheticEseBuilder::new(page_size);
        b.write_headers(3, if large { 0x66BC } else { 0x17 });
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
                large,
                true,
            )
        };

        let msys_rows = [
            build_record(
                &[
                    (1, Some(&1i32.to_le_bytes())),
                    (2, Some(&1i16.to_le_bytes())),
                    (3, Some(&61i32.to_le_bytes())),
                    (4, Some(&5i32.to_le_bytes())),
                    (5, Some(&0i32.to_le_bytes())),
                    (6, Some(&0i32.to_le_bytes())),
                    (7, Some(&0i32.to_le_bytes())),
                    (8, Some(&[0u8])),
                    (9, Some(&0i16.to_le_bytes())),
                    (10, Some(&0i32.to_le_bytes())),
                    (11, Some(&0u16.to_le_bytes())),
                ],
                &[(128, Some(b"MixedLvTbl"))],
                &[],
                large,
                true,
            ),
            build_record(
                &[
                    (1, Some(&61i32.to_le_bytes())),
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
                large,
                true,
            ),
            make_col(61, 1, 4, 4, 0, "RowId"),
            // flags = 0x1000 (Compressed) to verify ul_size is preserved for both 4B and 8B LIDs
            make_col(61, 256, 11, 0, 0x1000, "Payload"),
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

        let lid4_a: u32 = 1;
        let payload_4a = b"FOUR_BYTE_LID_ONE_PAYLOAD_EXACT_LEN".to_vec();

        // High 32 bits of lid8 collide with lid4_a = 1
        let lid8: u64 = 0x0000_0001_0000_0002;
        let payload_8 = b"HIGH_WORD_LID_EIGHT_PAYLOAD_EXACT_38".to_vec();

        // 4-byte LID whose chunk payload is exactly 8 bytes long (must stay in chunks_4, not sizes_8)
        let lid4_b: u32 = 2;
        let payload_4b = vec![0x18u8, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x42];

        let lv_entries: Vec<(Vec<u8>, Vec<u8>)> = vec![
            (
                lid4_a.to_be_bytes().to_vec(),
                make_lv_root_value(1, payload_4a.len() as u32).to_vec(),
            ),
            (make_lv_chunk_key_4(lid4_a, 0).to_vec(), payload_4a.clone()),
            (
                lid8.to_be_bytes().to_vec(),
                make_lv_root_value(1, payload_8.len() as u32).to_vec(),
            ),
            (make_lv_chunk_key_8(lid8, 0).to_vec(), payload_8.clone()),
            (
                lid4_b.to_be_bytes().to_vec(),
                make_lv_root_value(1, payload_4b.len() as u32).to_vec(),
            ),
            (make_lv_chunk_key_4(lid4_b, 0).to_vec(), payload_4b.clone()),
        ];
        let lv_refs: Vec<(&[u8], &[u8])> = lv_entries.iter().map(|(k, v)| (k.as_slice(), v.as_slice())).collect();
        b.write_raw_lv_page(6, 61, &lv_refs);

        let r0 = build_record(
            &[(1, Some(&0i32.to_le_bytes()))],
            &[],
            &[(256, 0x04, &lid4_a.to_le_bytes())],
            large,
            true,
        );
        let r1 = build_record(
            &[(1, Some(&1i32.to_le_bytes()))],
            &[],
            &[(256, 0x04, &lid8.to_le_bytes())],
            large,
            true,
        );
        let r2 = build_record(
            &[(1, Some(&2i32.to_le_bytes()))],
            &[],
            &[(256, 0x04, &lid4_b.to_le_bytes())],
            large,
            true,
        );
        b.write_leaf_page(
            5,
            61,
            PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
            0,
            0,
            &[],
            &[(0, 0, b"r0", &r0), (0, 0, b"r1", &r1), (0, 0, b"r2", &r2)],
        );

        let db = EseDatabase::from_bytes(&b.build()).expect("mixed LV db");
        let (tbl_res, warns) = capture_tracing_warnings(|| db.read_table("MixedLvTbl"));
        let tbl = tbl_res.expect("MixedLvTbl");
        assert!(
            warns.is_empty(),
            "expected 0 warnings on MixedLvTbl at page_size={page_size}, got: {warns:?}"
        );
        assert_eq!(tbl.rows.len(), 3);
        assert_eq!(tbl.rows[0].values.get("Payload"), Some(&EseValue::Binary(payload_4a)));
        assert_eq!(tbl.rows[1].values.get("Payload"), Some(&EseValue::Binary(payload_8)));
        assert_eq!(tbl.rows[2].values.get("Payload"), Some(&EseValue::Binary(payload_4b)));
    }
}

#[test]
fn lv_versioned_single_zero_byte_tombstone_skipped_cleanly() {
    use crate::ese::page::TagFlags;

    for page_size in [4096u32, 32768u32] {
        let large = page_size >= 16384;
        let mut b = SyntheticEseBuilder::new(page_size);
        b.write_headers(3, if large { 0x66BC } else { 0x17 });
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
                large,
                true,
            )
        };

        let msys_rows = [
            build_record(
                &[
                    (1, Some(&1i32.to_le_bytes())),
                    (2, Some(&1i16.to_le_bytes())),
                    (3, Some(&62i32.to_le_bytes())),
                    (4, Some(&5i32.to_le_bytes())),
                    (5, Some(&0i32.to_le_bytes())),
                    (6, Some(&0i32.to_le_bytes())),
                    (7, Some(&0i32.to_le_bytes())),
                    (8, Some(&[0u8])),
                    (9, Some(&0i16.to_le_bytes())),
                    (10, Some(&0i32.to_le_bytes())),
                    (11, Some(&0u16.to_le_bytes())),
                ],
                &[(128, Some(b"LvTombstoneTbl"))],
                &[],
                large,
                true,
            ),
            build_record(
                &[
                    (1, Some(&62i32.to_le_bytes())),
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
                large,
                true,
            ),
            make_col(62, 1, 4, 4, 0, "RowId"),
            make_col(62, 256, 11, 0, 0, "Payload"),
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

        let lid4: u32 = 1;
        let payload_4 = b"LV_TOMBSTONE_4B_EXACT".to_vec();
        let lid8: u64 = 0x0000_0002_0000_0003;
        let payload_8 = b"LV_TOMBSTONE_8B_EXACT".to_vec();
        let lid4_zero: u32 = 3;
        let payload_zero = vec![0x00u8];

        let k_r4 = lid4.to_be_bytes().to_vec();
        let v_r4 = make_lv_root_value(1, payload_4.len() as u32).to_vec();
        let k_c4 = make_lv_chunk_key_4(lid4, 0).to_vec();
        let k_t4 = make_lv_chunk_key_4(lid4, 100).to_vec();

        let k_r8 = lid8.to_be_bytes().to_vec();
        let v_r8 = make_lv_root_value(1, payload_8.len() as u32).to_vec();
        let k_c8 = make_lv_chunk_key_8(lid8, 0).to_vec();
        let k_t8 = make_lv_chunk_key_8(lid8, 200).to_vec();

        let k_rz = lid4_zero.to_be_bytes().to_vec();
        let v_rz = make_lv_root_value(1, 1).to_vec();
        let k_cz = make_lv_chunk_key_4(lid4_zero, 0).to_vec();

        let ver_flags = TagFlags::VERSION | TagFlags::DERIVED;
        let tombstone = [0x00u8];
        let lv_records: Vec<(u8, usize, &[u8], &[u8])> = vec![
            (0, 0, &k_r4, &v_r4),
            (0, 0, &k_c4, &payload_4),
            (ver_flags, 0, &k_t4, &tombstone),
            (0, 0, &k_r8, &v_r8),
            (0, 0, &k_c8, &payload_8),
            (TagFlags::VERSION, 0, &k_t8, &tombstone),
            (0, 0, &k_rz, &v_rz),
            (0, 0, &k_cz, &payload_zero),
        ];
        b.write_leaf_page(
            6,
            62,
            PageFlags::ROOT | PageFlags::LEAF | PageFlags::LONG_VALUE | PageFlags::NEW_RECORD_FORMAT,
            0,
            0,
            &[],
            &lv_records,
        );

        let r0 = build_record(
            &[(1, Some(&0i32.to_le_bytes()))],
            &[],
            &[(256, 0x04, &lid4.to_le_bytes())],
            large,
            true,
        );
        let r1 = build_record(
            &[(1, Some(&1i32.to_le_bytes()))],
            &[],
            &[(256, 0x04, &lid8.to_le_bytes())],
            large,
            true,
        );
        let r2 = build_record(
            &[(1, Some(&2i32.to_le_bytes()))],
            &[],
            &[(256, 0x04, &lid4_zero.to_le_bytes())],
            large,
            true,
        );
        b.write_leaf_page(
            5,
            62,
            PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
            0,
            0,
            &[],
            &[(0, 0, b"r0", &r0), (0, 0, b"r1", &r1), (0, 0, b"r2", &r2)],
        );

        let db = EseDatabase::from_bytes(&b.build()).expect("LV tombstone db");
        let (tbl_res, warns) = capture_tracing_warnings(|| db.read_table("LvTombstoneTbl"));
        let tbl = tbl_res.expect("LvTombstoneTbl");
        assert!(
            warns.is_empty(),
            "expected 0 warnings on LvTombstoneTbl at page_size={page_size}, got: {warns:?}"
        );
        assert_eq!(tbl.rows.len(), 3);
        assert_eq!(tbl.rows[0].values.get("Payload"), Some(&EseValue::Binary(payload_4)));
        assert_eq!(tbl.rows[1].values.get("Payload"), Some(&EseValue::Binary(payload_8)));
        assert_eq!(tbl.rows[2].values.get("Payload"), Some(&EseValue::Binary(payload_zero)));
    }
}

#[test]
fn lv_cumulative_chunk_overflow_warns_and_errors_across_all_paths_and_compress_caps() {
    use crate::ese::compress::{MAX_DECOMPRESSED_BYTES, decompress_ese_value};
    use crate::ese::lv::{LongValueIndex, MAX_LONG_VALUE_BYTES};

    assert_eq!(MAX_LONG_VALUE_BYTES, 16 * 1024 * 1024);

    // 1. End-to-end ESE DB with 257 LZ4 chunks (each 65,535 bytes -> 16,842,495 > 16 MiB)
    let mut b = SyntheticEseBuilder::new(32768);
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
                (3, Some(&88i32.to_le_bytes())),
                (4, Some(&5i32.to_le_bytes())),
                (5, Some(&0i32.to_le_bytes())),
                (6, Some(&0i32.to_le_bytes())),
                (7, Some(&0i32.to_le_bytes())),
                (8, Some(&[0u8])),
                (9, Some(&0i16.to_le_bytes())),
                (10, Some(&0i32.to_le_bytes())),
                (11, Some(&0u16.to_le_bytes())),
            ],
            &[(128, Some(b"LvOverflowTbl"))],
            &[],
            true,
            true,
        ),
        build_record(
            &[
                (1, Some(&88i32.to_le_bytes())),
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
            true,
            true,
        ),
        make_col(88, 1, 4, 4, 0, "RowId"),
        make_col(88, 256, 11, 0, 0x1000, "HugeBlob"),
    ];
    let msys_tags: Vec<(u8, usize, &[u8], &[u8])> = msys_rows
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let k = Box::leak(format!("o{i:02}").into_bytes().into_boxed_slice());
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

    let big_lz4_chunk = encode_ese_lz4(&vec![0x41u8; 65_535]);
    assert!(big_lz4_chunk.len() < 512);
    let lid: u32 = 1;
    let total_chunks = 257usize;
    let total_logical = (total_chunks * 65_535) as u32;
    let mut lv_items: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(total_chunks + 1);
    lv_items.push((
        lid.to_be_bytes().to_vec(),
        make_lv_root_value(1, total_logical).to_vec(),
    ));
    for i in 0..total_chunks {
        lv_items.push((
            make_lv_chunk_key_4(lid, (i * 65_535) as u32).to_vec(),
            big_lz4_chunk.clone(),
        ));
    }

    // Spread LV entries across leaf pages 7, 8, 9 under root branch page 6
    let chunk_size = 90usize;
    let mut leaf_pgnos = Vec::new();
    for (page_idx, slice) in lv_items.chunks(chunk_size).enumerate() {
        let pgno = 7 + page_idx as u32;
        let tags: Vec<(u8, usize, &[u8], &[u8])> = slice
            .iter()
            .map(|(k, v)| (0u8, 0usize, k.as_slice(), v.as_slice()))
            .collect();
        b.write_leaf_page(
            pgno,
            88,
            PageFlags::LEAF | PageFlags::LONG_VALUE | PageFlags::NEW_RECORD_FORMAT,
            0,
            0,
            &[],
            &tags,
        );
        leaf_pgnos.push((slice.last().unwrap().0.as_slice(), pgno));
    }
    b.write_branch_page(
        6,
        88,
        PageFlags::ROOT | PageFlags::PARENT | PageFlags::LONG_VALUE | PageFlags::NEW_RECORD_FORMAT,
        &leaf_pgnos,
    );

    let rec = build_record(
        &[(1, Some(&1i32.to_le_bytes()))],
        &[],
        &[(256, 0x04, &lid.to_le_bytes())],
        true,
        true,
    );
    b.write_leaf_page(
        5,
        88,
        PageFlags::ROOT | PageFlags::LEAF | PageFlags::NEW_RECORD_FORMAT,
        0,
        0,
        &[],
        &[(0, 0, b"r0", &rec)],
    );

    let db = EseDatabase::from_bytes(&b.build()).expect("overflow LV db");
    let err = db
        .read_table("LvOverflowTbl")
        .expect_err("cumulative > 16 MiB LV chunks must return Err");
    assert!(
        matches!(err, ForensicError::Parse { ref context, .. } if context == "ESE-LV"),
        "expected ESE-LV Parse error, got {err:?}"
    );

    // 2. Direct LongValueIndex::resolve_column across all 3 paths (warning + Err("ESE-LV"))
    let half_plus = MAX_LONG_VALUE_BYTES / 2 + 1;
    let lid_bytes = 7u32.to_le_bytes();

    // Path 1: uncompressed concatenation (!should_decompress)
    let idx_raw = LongValueIndex::from_test_chunks_4(
        7,
        Some((half_plus * 2) as u32),
        vec![
            (0, vec![0xAAu8; half_plus]),
            (half_plus as u32, vec![0xBBu8; half_plus]),
        ],
    );
    let mut w1 = Vec::new();
    let e1 = idx_raw
        .resolve_column(&lid_bytes, false, false, &mut w1)
        .expect_err("uncompressed concatenation overflow must fail");
    assert!(matches!(e1, ForensicError::Parse { ref context, .. } if context == "ESE-LV"));
    assert_eq!(w1.len(), 1);
    assert!(w1[0].message.contains("exceeds safety cap"));

    // Path 2: whole-stream compressed concatenation (tagged_compressed=true, chunk[1] lacks compression header)
    let mut stream_c0 = vec![0x01u8];
    stream_c0.resize(half_plus, 0xCC);
    let stream_c1 = vec![0x00u8; half_plus];
    let idx_whole = LongValueIndex::from_test_chunks_4(
        7,
        Some((half_plus * 2) as u32),
        vec![(0, stream_c0), (half_plus as u32, stream_c1)],
    );
    let mut w2 = Vec::new();
    let e2 = idx_whole
        .resolve_column(&lid_bytes, true, false, &mut w2)
        .expect_err("whole-stream compressed concatenation overflow must fail");
    assert!(matches!(e2, ForensicError::Parse { ref context, .. } if context == "ESE-LV"));
    assert_eq!(w2.len(), 1);
    assert!(w2[0].message.contains("exceeds safety cap"));

    // Path 3: per-chunk decompression loop
    let per_chunk_raw = vec![0x41u8; 65_535];
    let per_chunk_lz4 = encode_ese_lz4(&per_chunk_raw);
    let per_chunks: Vec<(u32, Vec<u8>)> = (0..257).map(|i| ((i * 65_535) as u32, per_chunk_lz4.clone())).collect();
    let idx_loop = LongValueIndex::from_test_chunks_4(7, Some((257 * 65_535) as u32), per_chunks);
    let mut w3 = Vec::new();
    let e3 = idx_loop
        .resolve_column(&lid_bytes, false, true, &mut w3)
        .expect_err("per-chunk cumulative overflow must fail");
    assert!(matches!(e3, ForensicError::Parse { ref context, .. } if context == "ESE-LV"));
    assert_eq!(w3.len(), 1);
    assert!(w3[0].message.contains("exceeds safety cap"));

    // 3. compress.rs MAX_DECOMPRESSED_BYTES on 0x01 raw wrapper, 0x08 7-bit ASCII, and 0x10 7-bit Unicode
    let mut cw = Vec::new();
    let mut over_raw = Vec::with_capacity(MAX_DECOMPRESSED_BYTES + 2);
    over_raw.push(0x01);
    over_raw.resize(MAX_DECOMPRESSED_BYTES + 2, 0x41);
    assert!(matches!(
        decompress_ese_value(&over_raw, &mut cw),
        Err(ForensicError::Parse { .. })
    ));

    let mut over_7bit_ascii = vec![0x08u8];
    over_7bit_ascii.resize(MAX_DECOMPRESSED_BYTES + 1, 0x41);
    assert!(matches!(
        decompress_ese_value(&over_7bit_ascii, &mut cw),
        Err(ForensicError::Parse { .. })
    ));

    let mut over_7bit_uni = vec![0x10u8];
    over_7bit_uni.resize(MAX_DECOMPRESSED_BYTES / 2 + 1, 0x41);
    assert!(matches!(
        decompress_ese_value(&over_7bit_uni, &mut cw),
        Err(ForensicError::Parse { .. })
    ));
}
