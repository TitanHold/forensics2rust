#![allow(clippy::cast_possible_truncation)]

use super::*;

fn write_name_struct(buf: &mut [u8], pos: usize, name: &str) -> (u32, usize) {
    let name_off = pos as u32;
    let utf16: Vec<u16> = name.encode_utf16().collect();
    buf[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes());
    buf[pos + 4..pos + 6].copy_from_slice(&0u16.to_le_bytes());
    buf[pos + 6..pos + 8].copy_from_slice(&(utf16.len() as u16).to_le_bytes());
    let mut p = pos + 8;
    for ch in utf16 {
        buf[p..p + 2].copy_from_slice(&ch.to_le_bytes());
        p += 2;
    }
    buf[p..p + 2].copy_from_slice(&0u16.to_le_bytes());
    p += 2;
    (name_off, p)
}

fn write_open_elem_cached_name(buf: &mut [u8], pos: usize, name_off: u32, close_tok: u8) -> usize {
    buf[pos] = 0x01;
    buf[pos + 1..pos + 3].copy_from_slice(&0xFFFFu16.to_le_bytes());
    buf[pos + 3..pos + 7].copy_from_slice(&0u32.to_le_bytes());
    buf[pos + 7..pos + 11].copy_from_slice(&name_off.to_le_bytes());
    buf[pos + 11] = close_tok;
    pos + 12
}

fn write_template_instance_hdr(buf: &mut [u8], pos: usize, tpl_id: u32, tpl_off: u32) -> usize {
    buf[pos] = 0x0C;
    buf[pos + 1] = 0x01;
    buf[pos + 2..pos + 6].copy_from_slice(&tpl_id.to_le_bytes());
    buf[pos + 6..pos + 10].copy_from_slice(&tpl_off.to_le_bytes());
    pos + 10
}

fn write_template_def_hdr(buf: &mut [u8], pos: usize) -> (u32, usize, usize) {
    let tpl_off = pos as u32;
    buf[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes()); // next_offset
    buf[pos + 4..pos + 20].copy_from_slice(&[0x22; 16]); // GUID
    let size_slot = pos + 20;
    buf[size_slot..size_slot + 4].copy_from_slice(&0u32.to_le_bytes());
    (tpl_off, size_slot, pos + 24)
}

fn write_empty_sub_array(buf: &mut [u8], pos: usize) -> usize {
    buf[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes());
    pos + 4
}

#[test]
fn recursion_depth_guard_rejects_excessive_nesting() {
    let mut cache = ChunkCache::default();
    let mut parse_budget = BinXmlBudget::new(MAX_BINXML_NODES, MAX_BINXML_BYTES);
    let mut inst_budget = BinXmlBudget::new(MAX_BINXML_NODES, MAX_BINXML_BYTES);
    let err = decode_fragment_nodes(
        &[],
        0,
        0,
        &mut cache,
        MAX_BINXML_DEPTH,
        &mut parse_budget,
        &mut inst_budget,
    )
    .expect_err("depth >= MAX_BINXML_DEPTH must error cleanly");
    assert!(matches!(err, ForensicError::Parse { .. }));
}

#[test]
fn deep_element_nesting_in_parse_node_sequence_returns_parse_error() {
    let mut chunk = vec![0u8; 65_536];
    let mut pos = CHUNK_HEADER_END;
    // FragmentHeader
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;

    // First element defines inline Name ("E") at name_off
    chunk[pos] = 0x01; // OpenStartElementTag (no attrs)
    chunk[pos + 1..pos + 3].copy_from_slice(&0xFFFFu16.to_le_bytes()); // dep_id
    chunk[pos + 3..pos + 7].copy_from_slice(&0u32.to_le_bytes()); // data_size
    let name_off = (pos + 11) as u32;
    chunk[pos + 7..pos + 11].copy_from_slice(&name_off.to_le_bytes());
    pos += 11;
    // Name struct: next(4) + hash(2) + num_chars(2) + "E\0"(4) = 12 bytes
    chunk[pos..pos + 4].copy_from_slice(&0u32.to_le_bytes());
    chunk[pos + 4..pos + 6].copy_from_slice(&0u16.to_le_bytes());
    chunk[pos + 6..pos + 8].copy_from_slice(&1u16.to_le_bytes());
    chunk[pos + 8..pos + 10].copy_from_slice(&u16::from(b'E').to_le_bytes());
    chunk[pos + 10..pos + 12].copy_from_slice(&0u16.to_le_bytes());
    pos += 12;
    chunk[pos] = 0x02; // CloseStartElementTag
    pos += 1;

    let depth_count = 4_500usize;
    for _ in 0..depth_count {
        chunk[pos] = 0x01;
        chunk[pos + 1..pos + 3].copy_from_slice(&0xFFFFu16.to_le_bytes());
        chunk[pos + 3..pos + 7].copy_from_slice(&0u32.to_le_bytes());
        chunk[pos + 7..pos + 11].copy_from_slice(&name_off.to_le_bytes());
        chunk[pos + 11] = 0x02;
        pos += 12;
    }
    for _ in 0..=depth_count {
        chunk[pos] = 0x04;
        pos += 1;
    }
    chunk[pos] = 0x00;
    pos += 1;

    let mut cache = ChunkCache::default();
    let err = decode_binxml_to_xml(&chunk, CHUNK_HEADER_END, pos, &mut cache)
        .expect_err("deeply nested 0x01/0x02 elements must return Parse error");
    assert!(matches!(err, ForensicError::Parse { .. }));
}

#[test]
fn chained_cached_templates_exceeding_max_depth_returns_parse_error() {
    let mut chunk = vec![0u8; 65_536];
    let mut pos = CHUNK_HEADER_END;

    // Seed Name "E" in ChunkCache via a simple initial record
    let rec_seed_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    chunk[pos] = 0x01;
    chunk[pos + 1..pos + 3].copy_from_slice(&0xFFFFu16.to_le_bytes());
    chunk[pos + 3..pos + 7].copy_from_slice(&0u32.to_le_bytes());
    let name_off_slot = pos + 7;
    pos += 11;
    let (name_off, next_pos) = write_name_struct(&mut chunk, pos, "E");
    chunk[name_off_slot..name_off_slot + 4].copy_from_slice(&name_off.to_le_bytes());
    pos = next_pos;
    chunk[pos] = 0x03; // empty <E/>
    chunk[pos + 1] = 0x00;
    let rec_seed_end = pos + 2;
    pos = rec_seed_end;

    // Build a 3-hop chain T_0 <- T_1 <- T_2 where each link adds 10 nested elements:
    // T_0: depth 11 (at root 0x0C: 1 + 11 = 12 < 32)
    // T_1: 10 elements + 0x0C(T_0) -> depth 22 (at root 0x0C: 1 + 22 = 23 < 32)
    // T_2: 10 elements + 0x0C(T_1) -> combined depth 12 + 22 = 34 >= 32 -> Parse error!
    let mut prev_tpl_off: Option<u32> = None;
    let mut record_ranges = Vec::new();
    for hop in 0..3u32 {
        let rec_start = pos;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;
        let tpl_off = (pos + 10) as u32;
        pos = write_template_instance_hdr(&mut chunk, pos, 100 + hop, tpl_off);
        let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, pos);
        pos = body_start;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;

        for _ in 0..10 {
            pos = write_open_elem_cached_name(&mut chunk, pos, name_off, 0x02);
        }
        if let Some(target_tpl) = prev_tpl_off {
            pos = write_template_instance_hdr(&mut chunk, pos, 99 + hop, target_tpl);
            pos = write_empty_sub_array(&mut chunk, pos);
        } else {
            pos = write_open_elem_cached_name(&mut chunk, pos, name_off, 0x03);
        }
        for _ in 0..10 {
            chunk[pos] = 0x04;
            pos += 1;
        }
        chunk[pos] = 0x00;
        pos += 1;

        let data_size = (pos - body_start) as u32;
        chunk[size_slot..size_slot + 4].copy_from_slice(&data_size.to_le_bytes());
        pos = write_empty_sub_array(&mut chunk, pos);
        chunk[pos] = 0x00;
        pos += 1;

        record_ranges.push((rec_start, pos));
        prev_tpl_off = Some(tpl_off);
    }

    let mut cache = ChunkCache::default();
    assert_eq!(
        decode_binxml_to_xml(&chunk, rec_seed_start, rec_seed_end, &mut cache).unwrap(),
        "<E/>"
    );
    decode_binxml_to_xml(&chunk, record_ranges[0].0, record_ranges[0].1, &mut cache)
        .expect("T_0 within MAX_BINXML_DEPTH must succeed");
    decode_binxml_to_xml(&chunk, record_ranges[1].0, record_ranges[1].1, &mut cache)
        .expect("T_1 <- T_0 within MAX_BINXML_DEPTH must succeed");
    let err = decode_binxml_to_xml(&chunk, record_ranges[2].0, record_ranges[2].1, &mut cache)
        .expect_err("T_2 <- T_1 <- T_0 exceeding MAX_BINXML_DEPTH must return Parse error");
    assert!(matches!(err, ForensicError::Parse { .. }));
}

#[test]
fn branching_cached_template_dag_exceeding_node_budget_returns_parse_error() {
    let mut chunk = vec![0u8; 65_536];
    let mut pos = CHUNK_HEADER_END;

    // Seed Name "E"
    let rec_seed_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    chunk[pos] = 0x01;
    chunk[pos + 1..pos + 3].copy_from_slice(&0xFFFFu16.to_le_bytes());
    chunk[pos + 3..pos + 7].copy_from_slice(&0u32.to_le_bytes());
    let name_off_slot = pos + 7;
    pos += 11;
    let (name_off, next_pos) = write_name_struct(&mut chunk, pos, "E");
    chunk[name_off_slot..name_off_slot + 4].copy_from_slice(&name_off.to_le_bytes());
    pos = next_pos;
    chunk[pos] = 0x03;
    chunk[pos + 1] = 0x00;
    let rec_seed_end = pos + 2;
    pos = rec_seed_end;

    // T_0 contains 8 sibling <E/> nodes; each T_k (k = 1..=28) references T_{k-1} twice.
    // Without node-budget enforcement, T_28 would clone 2^28 * 8 (> 2 billion) nodes.
    // With MAX_BINXML_NODES = 65_536, T_13 hits the node budget cleanly while depth (27) < 32.
    let mut record_ranges = Vec::new();
    let mut prev_tpl_off: Option<u32> = None;
    for level in 0..=28u32 {
        let rec_start = pos;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;
        let tpl_off = (pos + 10) as u32;
        pos = write_template_instance_hdr(&mut chunk, pos, 200 + level, tpl_off);
        let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, pos);
        pos = body_start;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;

        if let Some(target_tpl) = prev_tpl_off {
            for branch in 0..2u32 {
                pos = write_template_instance_hdr(&mut chunk, pos, 300 + level * 2 + branch, target_tpl);
                pos = write_empty_sub_array(&mut chunk, pos);
            }
        } else {
            for _ in 0..8 {
                pos = write_open_elem_cached_name(&mut chunk, pos, name_off, 0x03);
            }
        }
        chunk[pos] = 0x00;
        pos += 1;

        let data_size = (pos - body_start) as u32;
        chunk[size_slot..size_slot + 4].copy_from_slice(&data_size.to_le_bytes());
        pos = write_empty_sub_array(&mut chunk, pos);
        chunk[pos] = 0x00;
        pos += 1;

        record_ranges.push((rec_start, pos));
        prev_tpl_off = Some(tpl_off);
    }

    let mut cache = ChunkCache::default();
    decode_binxml_to_xml(&chunk, rec_seed_start, rec_seed_end, &mut cache).unwrap();

    let mut hit_node_budget_err = false;
    for (level, &(start, end)) in record_ranges.iter().enumerate() {
        match decode_binxml_to_xml(&chunk, start, end, &mut cache) {
            Ok(_) => {}
            Err(ForensicError::Parse { message, .. }) => {
                assert!(
                    message.contains("node count exceeded") || message.contains("node budget"),
                    "expected node budget error at level {level}, got: {message}"
                );
                assert!(
                    level < 16,
                    "budget should trip before exponential blowup, tripped at {level}"
                );
                hit_node_budget_err = true;
                break;
            }
            Err(other) => panic!("unexpected error at level {level}: {other:?}"),
        }
    }
    assert!(hit_node_budget_err, "branching template DAG must trip node budget");
}

#[test]
fn legitimate_depth_31_cached_template_succeeds_and_depth_32_fails() {
    let mut chunk = vec![0u8; 65_536];
    let mut pos = CHUNK_HEADER_END;

    // Seed Name "E"
    let rec_seed_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    chunk[pos] = 0x01;
    chunk[pos + 1..pos + 3].copy_from_slice(&0xFFFFu16.to_le_bytes());
    chunk[pos + 3..pos + 7].copy_from_slice(&0u32.to_le_bytes());
    let name_off_slot = pos + 7;
    pos += 11;
    let (name_off, next_pos) = write_name_struct(&mut chunk, pos, "E");
    chunk[name_off_slot..name_off_slot + 4].copy_from_slice(&name_off.to_le_bytes());
    pos = next_pos;
    chunk[pos] = 0x03;
    chunk[pos + 1] = 0x00;
    let rec_seed_end = pos + 2;
    pos = rec_seed_end;

    // Template reaching parse_node_sequence depth = 31 (MAX_BINXML_DEPTH - 1):
    // Root 0x0C (depth 0) -> resolve_template (depth 1) -> parse_ast_fragment (depth 2)
    // -> 29 nested 0x01+0x02 elements (depths 2..30, children at 31) -> 1 innermost 0x01+0x03 at depth 31.
    let rec_ok_miss_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    let tpl_off = (pos + 10) as u32;
    pos = write_template_instance_hdr(&mut chunk, pos, 500, tpl_off);
    let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, pos);
    pos = body_start;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    for _ in 0..29 {
        pos = write_open_elem_cached_name(&mut chunk, pos, name_off, 0x02);
    }
    pos = write_open_elem_cached_name(&mut chunk, pos, name_off, 0x03);
    for _ in 0..29 {
        chunk[pos] = 0x04;
        pos += 1;
    }
    chunk[pos] = 0x00;
    pos += 1;
    let data_size = (pos - body_start) as u32;
    chunk[size_slot..size_slot + 4].copy_from_slice(&data_size.to_le_bytes());
    pos = write_empty_sub_array(&mut chunk, pos);
    chunk[pos] = 0x00;
    pos += 1;
    let rec_ok_miss_end = pos;

    // Second record: cache hit at depth 1 (combined depth = 31 < 32 -> succeeds)
    let rec_ok_hit_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    pos = write_template_instance_hdr(&mut chunk, pos, 500, tpl_off);
    pos = write_empty_sub_array(&mut chunk, pos);
    chunk[pos] = 0x00;
    pos += 1;
    let rec_ok_hit_end = pos;

    // Third record: wrap cached template inside 1 outer 0x01+0x02 element (combined depth = 32 -> fails)
    let rec_fail_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    pos = write_open_elem_cached_name(&mut chunk, pos, name_off, 0x02);
    pos = write_template_instance_hdr(&mut chunk, pos, 500, tpl_off);
    pos = write_empty_sub_array(&mut chunk, pos);
    chunk[pos] = 0x04;
    chunk[pos + 1] = 0x00;
    pos += 2;
    let rec_fail_end = pos;

    let mut cache = ChunkCache::default();
    decode_binxml_to_xml(&chunk, rec_seed_start, rec_seed_end, &mut cache).unwrap();

    let xml_miss = decode_binxml_to_xml(&chunk, rec_ok_miss_start, rec_ok_miss_end, &mut cache)
        .expect("depth-31 template parse must succeed");
    let xml_hit = decode_binxml_to_xml(&chunk, rec_ok_hit_start, rec_ok_hit_end, &mut cache)
        .expect("depth-31 cached template hit must succeed");
    assert_eq!(xml_miss, xml_hit);
    assert!(xml_hit.starts_with("<E>") && xml_hit.ends_with("</E>"));

    let err = decode_binxml_to_xml(&chunk, rec_fail_start, rec_fail_end, &mut cache)
        .expect_err("depth-32 cached template hit must return Parse error");
    assert!(matches!(err, ForensicError::Parse { .. }));
}

#[test]
fn instantiate_ast_and_write_xml_enforce_depth_and_node_bounds() {
    // 33-level AstNode::Element tree exceeds MAX_BINXML_DEPTH = 32
    let mut ast = vec![AstNode::Frag(AstFrag::Text("leaf".to_string()))];
    for _ in 0..33 {
        ast = vec![AstNode::Element {
            name: "E".to_string(),
            dependency_id: 0xFFFF,
            attributes: Vec::new(),
            children: ast,
        }];
    }
    let mut budget = BinXmlBudget::new(MAX_BINXML_NODES, MAX_BINXML_BYTES);
    let inst_err =
        instantiate_ast(&ast, &[], 0, &mut budget).expect_err("instantiate_ast must reject depth >= MAX_BINXML_DEPTH");
    assert!(matches!(inst_err, ForensicError::Parse { .. }));

    // Tight node budget rejects excessive instantiation (including attribute-embedded XmlNodes)
    let wide_ast = vec![AstNode::Frag(AstFrag::Text("x".to_string())); 5];
    let mut tiny_budget = BinXmlBudget::new(4, MAX_BINXML_BYTES);
    let budget_err =
        instantiate_ast(&wide_ast, &[], 0, &mut tiny_budget).expect_err("instantiate_ast must enforce BinXmlBudget");
    assert!(matches!(budget_err, ForensicError::Parse { .. }));

    let attr_xml_ast = vec![AstNode::Element {
        name: "E".to_string(),
        dependency_id: 0xFFFF,
        attributes: vec![("a".to_string(), vec![AstFrag::Sub { id: 0, optional: false }])],
        children: Vec::new(),
    }];
    let attr_sub = vec![BinXmlValue::XmlNodes(vec![XmlNode::Text("1".to_string()); 5])];
    let mut attr_budget = BinXmlBudget::new(4, MAX_BINXML_BYTES);
    let attr_budget_err = instantiate_ast(&attr_xml_ast, &attr_sub, 0, &mut attr_budget)
        .expect_err("instantiate_ast must enforce BinXmlBudget on attribute XmlNodes");
    assert!(matches!(attr_budget_err, ForensicError::Parse { .. }));

    // 33-level XmlNode::Element tree exceeds MAX_BINXML_DEPTH = 32 in write_xml
    let mut xml_node = XmlNode::Text("leaf".to_string());
    for _ in 0..33 {
        xml_node = XmlNode::Element {
            name: "E".to_string(),
            attributes: Vec::new(),
            children: vec![xml_node],
        };
    }
    let mut out = String::new();
    let write_err = xml_node
        .write_xml(&mut out, 0, MAX_BINXML_BYTES)
        .expect_err("XmlNode::write_xml must reject depth >= MAX_BINXML_DEPTH");
    assert!(matches!(write_err, ForensicError::Parse { .. }));
}

#[test]
fn branching_cached_template_dag_with_large_array_sub_returns_parse_error() {
    let mut chunk = vec![0u8; 65_536];
    let mut pos = CHUNK_HEADER_END;

    // Leaf template T_leaf (empty body, 0 AST nodes; SubTemplate referencing it is 1 node)
    let rec_leaf_start = pos;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    pos += 4;
    let leaf_tpl_off = (pos + 10) as u32;
    pos = write_template_instance_hdr(&mut chunk, pos, 10, leaf_tpl_off);
    let (_, leaf_size_slot, leaf_body_start) = write_template_def_hdr(&mut chunk, pos);
    pos = leaf_body_start;
    chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    chunk[pos + 4] = 0x00;
    pos += 5;
    let leaf_data_size = (pos - leaf_body_start) as u32;
    chunk[leaf_size_slot..leaf_size_slot + 4].copy_from_slice(&leaf_data_size.to_le_bytes());
    pos = write_empty_sub_array(&mut chunk, pos);
    chunk[pos] = 0x00;
    pos += 1;
    let rec_leaf_end = pos;

    // T_0: 1 SubTemplate calling T_leaf with a 30,000-byte 0x84 (u8[]) substitution -> 30,000 Strings.
    // Records 1..=15 each define T_k with two 0x0C calls to T_{k-1}.
    // Without Array item accounting, T_15 stays <= 65,536 nodes while cloning > 983M Strings.
    let mut record_ranges = Vec::new();
    let mut prev_tpl_off: Option<u32> = None;
    for level in 0..=15u32 {
        let rec_start = pos;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;
        let tpl_off = (pos + 10) as u32;
        pos = write_template_instance_hdr(&mut chunk, pos, 100 + level, tpl_off);
        let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, pos);
        pos = body_start;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;

        if let Some(target_tpl) = prev_tpl_off {
            for branch in 0..2u32 {
                pos = write_template_instance_hdr(&mut chunk, pos, 300 + level * 2 + branch, target_tpl);
                pos = write_empty_sub_array(&mut chunk, pos);
            }
        } else {
            pos = write_template_instance_hdr(&mut chunk, pos, 11, leaf_tpl_off);
            chunk[pos..pos + 4].copy_from_slice(&1u32.to_le_bytes()); // num_subs = 1
            pos += 4;
            let arr_len = 30_000usize;
            chunk[pos..pos + 2].copy_from_slice(&(arr_len as u16).to_le_bytes());
            chunk[pos + 2] = 0x84; // u8[]
            chunk[pos + 3] = 0x00;
            pos += 4;
            chunk[pos..pos + arr_len].fill(0x41);
            pos += arr_len;
        }
        chunk[pos] = 0x00;
        pos += 1;

        let data_size = (pos - body_start) as u32;
        chunk[size_slot..size_slot + 4].copy_from_slice(&data_size.to_le_bytes());
        pos = write_empty_sub_array(&mut chunk, pos);
        chunk[pos] = 0x00;
        pos += 1;

        record_ranges.push((rec_start, pos));
        prev_tpl_off = Some(tpl_off);
    }

    let mut cache = ChunkCache::default();
    decode_binxml_to_xml(&chunk, rec_leaf_start, rec_leaf_end, &mut cache).unwrap();

    let mut tripped_parse_err = false;
    for (level, &(start, end)) in record_ranges.iter().enumerate() {
        match decode_binxml_to_xml(&chunk, start, end, &mut cache) {
            Ok(_) => {}
            Err(ForensicError::Parse { message, .. }) => {
                assert!(
                    message.contains("node count exceeded") || message.contains("byte budget exceeded"),
                    "expected node/byte budget error at level {level}, got: {message}"
                );
                assert!(
                    level <= 3,
                    "Array DAG should fail cleanly by level 2-3, failed at {level}"
                );
                tripped_parse_err = true;
                break;
            }
            Err(other) => panic!("unexpected error at level {level}: {other:?}"),
        }
    }
    assert!(tripped_parse_err, "15-level Array template DAG must fail cleanly");
}

#[test]
fn fanout_cached_template_dag_exceeding_byte_budget_returns_parse_error() {
    let mut chunk = vec![0u8; 65_536];
    let mut pos = CHUNK_HEADER_END;

    // T_0: 1 inline 0x05 0x0E binary literal of 30,000 bytes -> 60,000-byte hex String (1 node).
    // T_1..T_3: 16-way fanout; T_4: 15-way fanout (15 * 16^3 = 61,440 < MAX_BINXML_NODES, ~3.68 GiB without byte budget).
    let mut record_ranges = Vec::new();
    let mut prev_tpl_off: Option<u32> = None;
    let mut t2_tpl_off = 0u32;
    for level in 0..=4u32 {
        let rec_start = pos;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;
        let tpl_off = (pos + 10) as u32;
        if level == 2 {
            t2_tpl_off = tpl_off;
        }
        pos = write_template_instance_hdr(&mut chunk, pos, 400 + level, tpl_off);
        let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, pos);
        pos = body_start;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;

        if let Some(target_tpl) = prev_tpl_off {
            let fanout = if level == 4 { 15 } else { 16 };
            for branch in 0..fanout {
                pos = write_template_instance_hdr(&mut chunk, pos, 500 + level * 32 + branch, target_tpl);
                pos = write_empty_sub_array(&mut chunk, pos);
            }
        } else {
            let bin_len = 30_000usize;
            chunk[pos] = 0x05; // Value literal
            chunk[pos + 1] = 0x0E; // BinaryType -> 60,000 hex chars
            chunk[pos + 2..pos + 4].copy_from_slice(&(bin_len as u16).to_le_bytes());
            pos += 4;
            chunk[pos..pos + bin_len].fill(0xAB);
            pos += bin_len;
        }
        chunk[pos] = 0x00;
        pos += 1;

        let data_size = (pos - body_start) as u32;
        chunk[size_slot..size_slot + 4].copy_from_slice(&data_size.to_le_bytes());
        pos = write_empty_sub_array(&mut chunk, pos);
        chunk[pos] = 0x00;
        pos += 1;

        record_ranges.push((rec_start, pos));
        prev_tpl_off = Some(tpl_off);
    }

    let mut cache = ChunkCache::default();
    let mut hit_byte_budget_err = false;
    for (level, &(start, end)) in record_ranges.iter().enumerate() {
        match decode_binxml_to_xml(&chunk, start, end, &mut cache) {
            Ok(_) => {}
            Err(ForensicError::Parse { message, .. }) => {
                assert!(
                    message.contains("byte budget exceeded"),
                    "expected byte budget error at level {level}, got: {message}"
                );
                assert_eq!(level, 3, "T_0..T_2 fit under 16 MiB; T_3 must trip MAX_BINXML_BYTES");
                hit_byte_budget_err = true;
                break;
            }
            Err(other) => panic!("unexpected error at level {level}: {other:?}"),
        }
    }
    assert!(hit_byte_budget_err, "fanout template DAG must trip MAX_BINXML_BYTES");

    // Also verify MAX_CHUNK_CACHED_BYTES (64 MiB) rejects caching > 64 MiB across multiple small templates
    // that each stay individually within MAX_BINXML_BYTES (16 MiB) and MAX_BINXML_NODES (65,536).
    let mut cache_cap_err = false;
    for extra in 0..5u32 {
        let rec_start = pos;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;
        let tpl_off = (pos + 10) as u32;
        pos = write_template_instance_hdr(&mut chunk, pos, 800 + extra, tpl_off);
        let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, pos);
        pos = body_start;
        chunk[pos..pos + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
        pos += 4;
        pos = write_template_instance_hdr(&mut chunk, pos, 900 + extra, t2_tpl_off);
        pos = write_empty_sub_array(&mut chunk, pos);
        chunk[pos] = 0x00;
        pos += 1;
        let data_size = (pos - body_start) as u32;
        chunk[size_slot..size_slot + 4].copy_from_slice(&data_size.to_le_bytes());
        pos = write_empty_sub_array(&mut chunk, pos);
        chunk[pos] = 0x00;
        pos += 1;

        if let Err(ForensicError::Parse { message, .. }) = decode_binxml_to_xml(&chunk, rec_start, pos, &mut cache) {
            assert!(
                message.contains("chunk template cache byte budget exceeded"),
                "expected chunk cache byte budget error, got: {message}"
            );
            cache_cap_err = true;
            break;
        }
    }
    assert!(cache_cap_err, "ChunkCache must enforce MAX_CHUNK_CACHED_BYTES");
}

#[test]
fn eval_attr_frags_and_write_xml_enforce_array_and_byte_bounds() {
    // 1. eval_attr_frags enforces node budget on BinXmlValue::Array
    let attr_arr_ast = vec![AstNode::Element {
        name: "E".to_string(),
        dependency_id: 0xFFFF,
        attributes: vec![("a".to_string(), vec![AstFrag::Sub { id: 0, optional: false }])],
        children: Vec::new(),
    }];
    let arr_sub = vec![BinXmlValue::Array(vec!["x".to_string(); 5])];
    let mut node_budget = BinXmlBudget::new(4, MAX_BINXML_BYTES);
    let err = instantiate_ast(&attr_arr_ast, &arr_sub, 0, &mut node_budget)
        .expect_err("eval_attr_frags must enforce node budget on BinXmlValue::Array");
    assert!(matches!(err, ForensicError::Parse { .. }));

    // 2. eval_attr_frags enforces byte budget on BinXmlValue::Array, Scalar, and Text
    let arr_big_sub = vec![BinXmlValue::Array(vec!["abcdef".to_string(); 3])];
    let mut byte_budget = BinXmlBudget::new(MAX_BINXML_NODES, 20);
    let err = instantiate_ast(&attr_arr_ast, &arr_big_sub, 0, &mut byte_budget)
        .expect_err("eval_attr_frags must enforce byte budget on BinXmlValue::Array");
    assert!(matches!(err, ForensicError::Parse { .. }));

    let scalar_sub = vec![BinXmlValue::Scalar("0123456789".to_string())];
    let mut scalar_budget = BinXmlBudget::new(MAX_BINXML_NODES, 9);
    let err = instantiate_ast(&attr_arr_ast, &scalar_sub, 0, &mut scalar_budget)
        .expect_err("eval_attr_frags must enforce byte budget on BinXmlValue::Scalar");
    assert!(matches!(err, ForensicError::Parse { .. }));

    let attr_text_ast = vec![AstNode::Element {
        name: "E".to_string(),
        dependency_id: 0xFFFF,
        attributes: vec![("a".to_string(), vec![AstFrag::Text("0123456789".to_string())])],
        children: Vec::new(),
    }];
    let mut text_budget = BinXmlBudget::new(MAX_BINXML_NODES, 9);
    let err = instantiate_ast(&attr_text_ast, &[], 0, &mut text_budget)
        .expect_err("eval_attr_frags must enforce byte budget on AstFrag::Text");
    assert!(matches!(err, ForensicError::Parse { .. }));

    // 3. instantiate_ast enforces node & byte budgets on child BinXmlValue::Array
    let child_sub_ast = vec![AstNode::Frag(AstFrag::Sub { id: 0, optional: false })];
    let mut child_node_budget = BinXmlBudget::new(4, MAX_BINXML_BYTES);
    let err = instantiate_ast(&child_sub_ast, &arr_sub, 0, &mut child_node_budget)
        .expect_err("instantiate_ast must enforce node budget on child BinXmlValue::Array");
    assert!(matches!(err, ForensicError::Parse { .. }));

    let mut child_byte_budget = BinXmlBudget::new(MAX_BINXML_NODES, 20);
    let err = instantiate_ast(&child_sub_ast, &arr_big_sub, 0, &mut child_byte_budget)
        .expect_err("instantiate_ast must enforce byte budget on child BinXmlValue::Array");
    assert!(matches!(err, ForensicError::Parse { .. }));

    // 4. XmlNode::write_xml enforces byte cap across Text, escaped '&', CDATA ']]>', and attributes
    let mut out = String::new();
    let err = XmlNode::Text("a".repeat(100))
        .write_xml(&mut out, 0, 50)
        .expect_err("write_xml must enforce max_bytes on Text");
    assert!(matches!(err, ForensicError::Parse { .. }));

    out.clear();
    let err = XmlNode::Text("&".repeat(20))
        .write_xml(&mut out, 0, 50)
        .expect_err("write_xml must enforce max_bytes on escaped Text");
    assert!(matches!(err, ForensicError::Parse { .. }));

    out.clear();
    let err = XmlNode::CData("]]>".repeat(10))
        .write_xml(&mut out, 0, 50)
        .expect_err("write_xml must enforce max_bytes on escaped CData");
    assert!(matches!(err, ForensicError::Parse { .. }));

    out.clear();
    let elem = XmlNode::Element {
        name: "E".to_string(),
        attributes: vec![("k".to_string(), "\"".repeat(20))],
        children: Vec::new(),
    };
    let err = elem
        .write_xml(&mut out, 0, 50)
        .expect_err("write_xml must enforce max_bytes on escaped attributes");
    assert!(matches!(err, ForensicError::Parse { .. }));
}

#[test]
fn overflowing_32bit_name_and_template_offsets_fail_cleanly() {
    let mut chunk = vec![0u8; 65_536];
    let start = CHUNK_HEADER_END;

    // 1. Out-of-bounds u32::MAX-range Name offset inside OpenStartElementTag
    let mut p = start;
    chunk[p..p + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    p += 4;
    chunk[p] = 0x01;
    chunk[p + 1..p + 3].copy_from_slice(&0xFFFFu16.to_le_bytes());
    chunk[p + 3..p + 7].copy_from_slice(&0u32.to_le_bytes());
    chunk[p + 7..p + 11].copy_from_slice(&0xFFFF_FFF8u32.to_le_bytes());
    chunk[p + 11] = 0x03;
    chunk[p + 12] = 0x00;
    let mut cache = ChunkCache::default();
    assert!(matches!(
        decode_binxml_to_xml(&chunk, start, p + 13, &mut cache),
        Err(ForensicError::Parse { .. })
    ));

    // 2. Out-of-bounds u32::MAX-range TemplateDefinition offset
    let mut q = start;
    chunk[q..q + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    q += 4;
    q = write_template_instance_hdr(&mut chunk, q, 1, 0xFFFF_FFF0);
    q = write_empty_sub_array(&mut chunk, q);
    chunk[q] = 0x00;
    assert!(matches!(
        decode_binxml_to_xml(&chunk, start, q + 1, &mut cache),
        Err(ForensicError::Parse { .. })
    ));

    // 3. Inline TemplateDefinition with data_size = u32::MAX
    let mut r = start;
    chunk[r..r + 4].copy_from_slice(&[0x0F, 0x01, 0x01, 0x00]);
    r += 4;
    let tpl_off = (r + 10) as u32;
    r = write_template_instance_hdr(&mut chunk, r, 2, tpl_off);
    let (_, size_slot, body_start) = write_template_def_hdr(&mut chunk, r);
    chunk[size_slot..size_slot + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    chunk[body_start] = 0x00;
    assert!(matches!(
        decode_binxml_to_xml(&chunk, start, body_start + 1, &mut cache),
        Err(ForensicError::Parse { .. })
    ));
}
