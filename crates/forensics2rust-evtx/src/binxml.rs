use std::collections::HashMap;
use std::fmt::Write as _;

use chrono::{DateTime, NaiveDate, Utc};
use forensics2rust_core::{
    ForensicError, bytes_to_hex_lower, filetime_to_utc, parse_guid_le_braced, parse_sid, read_utf16_le,
};

const MAX_BINXML_DEPTH: usize = 32;
const MAX_BINXML_NODES: usize = 65_536;
const MAX_CHUNK_CACHED_NODES: usize = 262_144;
const MAX_BINXML_BYTES: usize = 16 * 1024 * 1024;
const MAX_CHUNK_CACHED_BYTES: usize = 64 * 1024 * 1024;
const CHUNK_HEADER_END: usize = 0x200;

#[derive(Debug, Clone)]
struct CachedTemplate {
    nodes: Vec<AstNode>,
    max_depth: usize,
    node_count: usize,
    byte_size: usize,
}

#[derive(Debug, Clone, Copy)]
struct BinXmlBudget {
    nodes_used: usize,
    node_limit: usize,
    bytes_used: usize,
    byte_limit: usize,
}

impl BinXmlBudget {
    fn new(node_limit: usize, byte_limit: usize) -> Self {
        Self {
            nodes_used: 0,
            node_limit,
            bytes_used: 0,
            byte_limit,
        }
    }

    fn remaining_bytes(&self) -> usize {
        self.byte_limit.saturating_sub(self.bytes_used)
    }

    fn consume_nodes(&mut self, count: usize) -> Result<(), ForensicError> {
        let next = self
            .nodes_used
            .checked_add(count)
            .ok_or_else(|| ForensicError::parse("BinXML", "BinXML node budget overflow"))?;
        if next > self.node_limit {
            return Err(ForensicError::parse(
                "BinXML",
                format!("BinXML node count exceeded {}", self.node_limit),
            ));
        }
        self.nodes_used = next;
        Ok(())
    }

    fn consume_bytes(&mut self, bytes: usize) -> Result<(), ForensicError> {
        let next = self
            .bytes_used
            .checked_add(bytes)
            .ok_or_else(|| ForensicError::parse("BinXML", "BinXML byte budget overflow"))?;
        if next > self.byte_limit {
            return Err(ForensicError::parse(
                "BinXML",
                format!("BinXML byte budget exceeded {}", self.byte_limit),
            ));
        }
        self.bytes_used = next;
        Ok(())
    }

    fn consume(&mut self, nodes: usize, bytes: usize) -> Result<(), ForensicError> {
        let next_nodes = self
            .nodes_used
            .checked_add(nodes)
            .ok_or_else(|| ForensicError::parse("BinXML", "BinXML node budget overflow"))?;
        if next_nodes > self.node_limit {
            return Err(ForensicError::parse(
                "BinXML",
                format!("BinXML node count exceeded {}", self.node_limit),
            ));
        }
        let next_bytes = self
            .bytes_used
            .checked_add(bytes)
            .ok_or_else(|| ForensicError::parse("BinXML", "BinXML byte budget overflow"))?;
        if next_bytes > self.byte_limit {
            return Err(ForensicError::parse(
                "BinXML",
                format!("BinXML byte budget exceeded {}", self.byte_limit),
            ));
        }
        self.nodes_used = next_nodes;
        self.bytes_used = next_bytes;
        Ok(())
    }
}

/// Cached chunk-local `Name` strings and `TemplateDefinition` ASTs.
#[derive(Debug, Default)]
pub(crate) struct ChunkCache {
    names: HashMap<u32, String>,
    templates: HashMap<u32, CachedTemplate>,
    total_cached_nodes: usize,
    total_cached_bytes: usize,
}

#[derive(Debug, Clone)]
enum AstNode {
    Element {
        name: String,
        dependency_id: u16,
        attributes: Vec<(String, Vec<AstFrag>)>,
        children: Vec<AstNode>,
    },
    Frag(AstFrag),
    SubTemplate {
        nodes: Vec<AstNode>,
        subs: Vec<BinXmlValue>,
    },
}

#[derive(Debug, Clone)]
enum AstFrag {
    Text(String),
    CData(String),
    Sub { id: u16, optional: bool },
}

#[derive(Debug, Clone)]
enum BinXmlValue {
    Null,
    Scalar(String),
    Array(Vec<String>),
    XmlNodes(Vec<XmlNode>),
}

impl BinXmlValue {
    fn is_null(&self) -> bool {
        matches!(self, Self::Null)
    }
}

#[derive(Debug, Clone)]
enum XmlNode {
    Element {
        name: String,
        attributes: Vec<(String, String)>,
        children: Vec<XmlNode>,
    },
    Text(String),
    CData(String),
}

impl XmlNode {
    fn write_xml(&self, out: &mut String, depth: usize, max_bytes: usize) -> Result<(), ForensicError> {
        if depth >= MAX_BINXML_DEPTH {
            return Err(ForensicError::parse(
                "BinXML",
                format!("BinXML XML serialization depth exceeded {MAX_BINXML_DEPTH}"),
            ));
        }
        match self {
            Self::Text(t) => push_xml_text(out, t, max_bytes)?,
            Self::CData(c) => {
                push_bounded_str(out, "<![CDATA[", max_bytes)?;
                let mut rest = c.as_str();
                while let Some(idx) = rest.find("]]>") {
                    push_bounded_str(out, &rest[..idx], max_bytes)?;
                    push_bounded_str(out, "]]]]><![CDATA[>", max_bytes)?;
                    rest = &rest[idx + 3..];
                }
                push_bounded_str(out, rest, max_bytes)?;
                push_bounded_str(out, "]]>", max_bytes)?;
            }
            Self::Element {
                name,
                attributes,
                children,
            } => {
                push_bounded_str(out, "<", max_bytes)?;
                push_bounded_str(out, name, max_bytes)?;
                for (k, v) in attributes {
                    push_bounded_str(out, " ", max_bytes)?;
                    push_bounded_str(out, k, max_bytes)?;
                    push_bounded_str(out, "=\"", max_bytes)?;
                    push_xml_attr(out, v, max_bytes)?;
                    push_bounded_str(out, "\"", max_bytes)?;
                }
                if children.is_empty() {
                    push_bounded_str(out, "/>", max_bytes)?;
                } else {
                    push_bounded_str(out, ">", max_bytes)?;
                    for child in children {
                        child.write_xml(out, depth + 1, max_bytes)?;
                    }
                    push_bounded_str(out, "</", max_bytes)?;
                    push_bounded_str(out, name, max_bytes)?;
                    push_bounded_str(out, ">", max_bytes)?;
                }
            }
        }
        Ok(())
    }
}

fn push_bounded_str(out: &mut String, s: &str, max_bytes: usize) -> Result<(), ForensicError> {
    let next = out
        .len()
        .checked_add(s.len())
        .ok_or_else(|| ForensicError::parse("BinXML", "BinXML XML output size overflow"))?;
    if next > max_bytes {
        return Err(ForensicError::parse(
            "BinXML",
            format!("BinXML XML output exceeded {max_bytes} bytes"),
        ));
    }
    out.push_str(s);
    Ok(())
}

fn push_xml_text(out: &mut String, s: &str, max_bytes: usize) -> Result<(), ForensicError> {
    for ch in s.chars() {
        match ch {
            '&' => push_bounded_str(out, "&amp;", max_bytes)?,
            '<' => push_bounded_str(out, "&lt;", max_bytes)?,
            '>' => push_bounded_str(out, "&gt;", max_bytes)?,
            _ => {
                let next = out
                    .len()
                    .checked_add(ch.len_utf8())
                    .ok_or_else(|| ForensicError::parse("BinXML", "BinXML XML output size overflow"))?;
                if next > max_bytes {
                    return Err(ForensicError::parse(
                        "BinXML",
                        format!("BinXML XML output exceeded {max_bytes} bytes"),
                    ));
                }
                out.push(ch);
            }
        }
    }
    Ok(())
}

fn push_xml_attr(out: &mut String, s: &str, max_bytes: usize) -> Result<(), ForensicError> {
    for ch in s.chars() {
        match ch {
            '&' => push_bounded_str(out, "&amp;", max_bytes)?,
            '<' => push_bounded_str(out, "&lt;", max_bytes)?,
            '>' => push_bounded_str(out, "&gt;", max_bytes)?,
            '"' => push_bounded_str(out, "&quot;", max_bytes)?,
            '\'' => push_bounded_str(out, "&apos;", max_bytes)?,
            _ => {
                let next = out
                    .len()
                    .checked_add(ch.len_utf8())
                    .ok_or_else(|| ForensicError::parse("BinXML", "BinXML XML output size overflow"))?;
                if next > max_bytes {
                    return Err(ForensicError::parse(
                        "BinXML",
                        format!("BinXML XML output exceeded {max_bytes} bytes"),
                    ));
                }
                out.push(ch);
            }
        }
    }
    Ok(())
}

/// Decodes a BinXML payload at `chunk[start..end]` (chunk-relative offsets) into
/// a well-formed UTF-8 XML string.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn decode_binxml_to_xml(
    chunk: &[u8],
    start: usize,
    end: usize,
    cache: &mut ChunkCache,
) -> Result<String, ForensicError> {
    decode_binxml_to_xml_with_budget(chunk, start, end, cache, MAX_BINXML_BYTES)
}

/// Decodes a BinXML payload enforcing an explicit per-record XML byte cap bounded by `max_bytes`.
pub(crate) fn decode_binxml_to_xml_with_budget(
    chunk: &[u8],
    start: usize,
    end: usize,
    cache: &mut ChunkCache,
    max_bytes: usize,
) -> Result<String, ForensicError> {
    let effective_limit = MAX_BINXML_BYTES.min(max_bytes);
    let mut parse_budget = BinXmlBudget::new(MAX_BINXML_NODES, MAX_BINXML_BYTES);
    let mut inst_budget = BinXmlBudget::new(MAX_BINXML_NODES, effective_limit);
    let (nodes, _) = decode_fragment_nodes(chunk, start, end, cache, 0, &mut parse_budget, &mut inst_budget)?;
    let mut xml = String::with_capacity(512);
    for node in &nodes {
        node.write_xml(&mut xml, 0, effective_limit)?;
    }
    Ok(xml)
}

fn decode_fragment_nodes(
    chunk: &[u8],
    start: usize,
    end: usize,
    cache: &mut ChunkCache,
    depth: usize,
    parse_budget: &mut BinXmlBudget,
    inst_budget: &mut BinXmlBudget,
) -> Result<(Vec<XmlNode>, usize), ForensicError> {
    if depth >= MAX_BINXML_DEPTH {
        return Err(ForensicError::parse(
            "BinXML",
            format!("BinXML nesting depth exceeded {MAX_BINXML_DEPTH}"),
        ));
    }
    let mut cursor = start;
    let (ast, max_depth_reached) =
        parse_ast_fragment(chunk, &mut cursor, end, cache, depth, parse_budget, inst_budget)?;
    let nodes = instantiate_ast(&ast, &[], depth, inst_budget)?;
    Ok((nodes, max_depth_reached))
}

#[derive(Debug, Clone, Copy, Default)]
struct AstMeasurement {
    node_count: usize,
    byte_size: usize,
}

impl AstMeasurement {
    fn add(&mut self, other: Self) {
        self.node_count = self.node_count.saturating_add(other.node_count);
        self.byte_size = self.byte_size.saturating_add(other.byte_size);
    }
}

fn array_rendered_len(items: &[String]) -> usize {
    if items.is_empty() {
        0
    } else {
        let sum: usize = items.iter().map(String::len).sum();
        sum.saturating_add(items.len().saturating_sub(1).saturating_mul(2))
    }
}

fn measure_binxml_value(val: &BinXmlValue) -> AstMeasurement {
    match val {
        BinXmlValue::Null => AstMeasurement {
            node_count: 1,
            byte_size: std::mem::size_of::<BinXmlValue>(),
        },
        BinXmlValue::Scalar(s) => AstMeasurement {
            node_count: 1,
            byte_size: s.len(),
        },
        BinXmlValue::Array(items) => {
            let str_bytes: usize = items.iter().map(String::len).sum();
            AstMeasurement {
                node_count: items.len().max(1),
                byte_size: str_bytes.saturating_add(items.len()),
            }
        }
        BinXmlValue::XmlNodes(xml_nodes) => measure_xml_nodes(xml_nodes),
    }
}

fn measure_ast(nodes: &[AstNode]) -> AstMeasurement {
    let mut total = AstMeasurement::default();
    let mut stack: Vec<&AstNode> = nodes.iter().collect();
    while let Some(node) = stack.pop() {
        total.node_count = total.node_count.saturating_add(1);
        match node {
            AstNode::Frag(frag) => match frag {
                AstFrag::Text(s) | AstFrag::CData(s) => {
                    total.byte_size = total.byte_size.saturating_add(s.len());
                }
                AstFrag::Sub { .. } => {}
            },
            AstNode::Element {
                name,
                attributes,
                children,
                ..
            } => {
                total.byte_size = total.byte_size.saturating_add(name.len());
                for (attr_name, frags) in attributes {
                    total.byte_size = total.byte_size.saturating_add(attr_name.len());
                    total.node_count = total.node_count.saturating_add(1 + frags.len());
                    for frag in frags {
                        if let AstFrag::Text(s) | AstFrag::CData(s) = frag {
                            total.byte_size = total.byte_size.saturating_add(s.len());
                        }
                    }
                }
                stack.extend(children.iter());
            }
            AstNode::SubTemplate { nodes: inner, subs } => {
                stack.extend(inner.iter());
                for sub in subs {
                    total.add(measure_binxml_value(sub));
                }
            }
        }
    }
    total
}

fn measure_xml_nodes(nodes: &[XmlNode]) -> AstMeasurement {
    let mut total = AstMeasurement::default();
    let mut stack: Vec<&XmlNode> = nodes.iter().collect();
    while let Some(node) = stack.pop() {
        total.node_count = total.node_count.saturating_add(1);
        match node {
            XmlNode::Text(s) | XmlNode::CData(s) => {
                total.byte_size = total.byte_size.saturating_add(s.len());
            }
            XmlNode::Element {
                name,
                attributes,
                children,
            } => {
                total.byte_size = total.byte_size.saturating_add(name.len());
                for (k, v) in attributes {
                    total.byte_size = total.byte_size.saturating_add(k.len()).saturating_add(v.len());
                }
                stack.extend(children.iter());
            }
        }
    }
    total
}

fn xml_nodes_max_rel_depth(nodes: &[XmlNode]) -> usize {
    let mut max_rel = 0usize;
    let mut stack: Vec<(&XmlNode, usize)> = nodes.iter().map(|n| (n, 0)).collect();
    while let Some((node, rel)) = stack.pop() {
        max_rel = max_rel.max(rel);
        if let XmlNode::Element { children, .. } = node {
            for child in children {
                stack.push((child, rel + 1));
            }
        }
    }
    max_rel
}

fn instantiate_ast(
    ast: &[AstNode],
    subs: &[BinXmlValue],
    depth: usize,
    budget: &mut BinXmlBudget,
) -> Result<Vec<XmlNode>, ForensicError> {
    if depth >= MAX_BINXML_DEPTH {
        return Err(ForensicError::parse(
            "BinXML",
            format!("BinXML template instantiation depth exceeded {MAX_BINXML_DEPTH}"),
        ));
    }
    let mut out = Vec::new();
    for node in ast {
        match node {
            AstNode::Frag(frag) => match frag {
                AstFrag::Text(t) => {
                    budget.consume(1, t.len())?;
                    out.push(XmlNode::Text(t.clone()));
                }
                AstFrag::CData(c) => {
                    budget.consume(1, c.len())?;
                    out.push(XmlNode::CData(c.clone()));
                }
                AstFrag::Sub { id, optional } => {
                    if let Some(val) = subs.get(usize::from(*id)) {
                        match val {
                            BinXmlValue::Null => {
                                if !optional {
                                    // Omitted / empty
                                }
                            }
                            BinXmlValue::XmlNodes(children) => {
                                if !children.is_empty()
                                    && depth.saturating_add(xml_nodes_max_rel_depth(children)) >= MAX_BINXML_DEPTH
                                {
                                    return Err(ForensicError::parse(
                                        "BinXML",
                                        format!("BinXML substituted XML depth exceeded {MAX_BINXML_DEPTH}"),
                                    ));
                                }
                                let meas = measure_xml_nodes(children);
                                budget.consume(meas.node_count, meas.byte_size)?;
                                out.extend(children.iter().cloned());
                            }
                            BinXmlValue::Scalar(s) => {
                                budget.consume(1, s.len())?;
                                out.push(XmlNode::Text(s.clone()));
                            }
                            BinXmlValue::Array(items) => {
                                let rendered_bytes = array_rendered_len(items);
                                budget.consume(items.len().max(1), rendered_bytes)?;
                                out.push(XmlNode::Text(items.join("; ")));
                            }
                        }
                    }
                }
            },
            AstNode::Element {
                name,
                dependency_id,
                attributes,
                children,
            } => {
                if *dependency_id != 0xFFFF
                    && matches!(subs.get(usize::from(*dependency_id)), None | Some(BinXmlValue::Null))
                {
                    continue;
                }
                let mut rendered_attrs = Vec::new();
                for (attr_name, frags) in attributes {
                    budget.consume(1, attr_name.len())?;
                    if let Some(val) = eval_attr_frags(frags, subs, depth, budget)? {
                        rendered_attrs.push((attr_name.clone(), val));
                    }
                }
                let rendered_children = if children.is_empty() {
                    Vec::new()
                } else {
                    instantiate_ast(children, subs, depth + 1, budget)?
                };
                budget.consume(1, name.len())?;
                out.push(XmlNode::Element {
                    name: name.clone(),
                    attributes: rendered_attrs,
                    children: rendered_children,
                });
            }
            AstNode::SubTemplate {
                nodes,
                subs: inner_subs,
            } => {
                if !nodes.is_empty() {
                    out.extend(instantiate_ast(nodes, inner_subs, depth + 1, budget)?);
                }
            }
        }
    }
    Ok(out)
}

fn eval_attr_frags(
    frags: &[AstFrag],
    subs: &[BinXmlValue],
    depth: usize,
    budget: &mut BinXmlBudget,
) -> Result<Option<String>, ForensicError> {
    let mut buf = String::new();
    let mut has_literal_or_present_sub = false;
    let mut had_any_sub = false;

    for frag in frags {
        match frag {
            AstFrag::Text(t) | AstFrag::CData(t) => {
                budget.consume(1, t.len())?;
                buf.push_str(t);
                has_literal_or_present_sub = true;
            }
            AstFrag::Sub { id, optional } => {
                had_any_sub = true;
                match subs.get(usize::from(*id)) {
                    Some(val) if !val.is_null() => match val {
                        BinXmlValue::Null => {}
                        BinXmlValue::Scalar(s) => {
                            budget.consume(1, s.len())?;
                            buf.push_str(s);
                            has_literal_or_present_sub = true;
                        }
                        BinXmlValue::Array(items) => {
                            let rendered_bytes = array_rendered_len(items);
                            budget.consume(items.len().max(1), rendered_bytes)?;
                            for (idx, item) in items.iter().enumerate() {
                                if idx > 0 {
                                    buf.push_str("; ");
                                }
                                buf.push_str(item);
                            }
                            has_literal_or_present_sub = true;
                        }
                        BinXmlValue::XmlNodes(xml_nodes) => {
                            let meas = measure_xml_nodes(xml_nodes);
                            budget.consume_nodes(meas.node_count)?;
                            if meas.byte_size > budget.remaining_bytes() {
                                return Err(ForensicError::parse(
                                    "BinXML",
                                    format!("BinXML byte budget exceeded {}", budget.byte_limit),
                                ));
                            }
                            let start_len = buf.len();
                            let max_out = start_len.saturating_add(budget.remaining_bytes());
                            for n in xml_nodes {
                                n.write_xml(&mut buf, depth, max_out)?;
                            }
                            let written = buf.len().saturating_sub(start_len);
                            budget.consume_bytes(written.max(meas.byte_size))?;
                            has_literal_or_present_sub = true;
                        }
                    },
                    _ if *optional => {}
                    _ => {}
                }
            }
        }
    }

    if had_any_sub && !has_literal_or_present_sub {
        Ok(None)
    } else {
        Ok(Some(buf))
    }
}

struct Cursor<'a> {
    chunk: &'a [u8],
    pos: usize,
    end: usize,
}

impl<'a> Cursor<'a> {
    fn new(chunk: &'a [u8], pos: usize, end: usize) -> Result<Self, ForensicError> {
        if end > chunk.len() || pos > end {
            return Err(ForensicError::parse(
                "BinXML",
                format!("invalid BinXML bounds [{pos}..{end}] for chunk len {}", chunk.len()),
            ));
        }
        Ok(Self { chunk, pos, end })
    }

    fn remaining(&self) -> usize {
        self.end.saturating_sub(self.pos)
    }

    fn peek_u8(&self) -> Option<u8> {
        if self.pos < self.end {
            Some(self.chunk[self.pos])
        } else {
            None
        }
    }

    fn read_u8(&mut self) -> Result<u8, ForensicError> {
        if self.pos >= self.end {
            return Err(ForensicError::parse(
                "BinXML",
                format!("unexpected EOF reading u8 at offset {}", self.pos),
            ));
        }
        let v = self.chunk[self.pos];
        self.pos += 1;
        Ok(v)
    }

    fn read_u16(&mut self) -> Result<u16, ForensicError> {
        let bytes = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, ForensicError> {
        let bytes = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], ForensicError> {
        let next = self
            .pos
            .checked_add(len)
            .ok_or_else(|| ForensicError::parse("BinXML", "cursor integer overflow"))?;
        if next > self.end {
            return Err(ForensicError::parse(
                "BinXML",
                format!(
                    "unexpected EOF at offset {} (needed {len} bytes, {} left)",
                    self.pos,
                    self.remaining()
                ),
            ));
        }
        let slice = &self.chunk[self.pos..next];
        self.pos = next;
        Ok(slice)
    }

    fn read_utf16_chars(&mut self, num_chars: usize) -> Result<String, ForensicError> {
        let byte_len = num_chars
            .checked_mul(2)
            .ok_or_else(|| ForensicError::parse("BinXML", "UTF-16 string length overflow"))?;
        let slice = self.read_bytes(byte_len)?;
        Ok(read_utf16_le(slice))
    }
}

fn parse_ast_fragment(
    chunk: &[u8],
    cursor_pos: &mut usize,
    end: usize,
    cache: &mut ChunkCache,
    depth: usize,
    parse_budget: &mut BinXmlBudget,
    inst_budget: &mut BinXmlBudget,
) -> Result<(Vec<AstNode>, usize), ForensicError> {
    if depth >= MAX_BINXML_DEPTH {
        return Err(ForensicError::parse(
            "BinXML",
            format!("BinXML recursion depth exceeded {MAX_BINXML_DEPTH}"),
        ));
    }
    let mut cur = Cursor::new(chunk, *cursor_pos, end)?;
    if cur.remaining() == 0 {
        return Ok((Vec::new(), depth));
    }

    // Optional FragmentHeader (0x0F)
    if cur.peek_u8() == Some(0x0F) {
        let _tok = cur.read_u8()?;
        let _major = cur.read_u8()?;
        let _minor = cur.read_u8()?;
        let _flags = cur.read_u8()?;
    }

    let mut max_depth_reached = depth;
    let nodes = parse_node_sequence(
        &mut cur,
        cache,
        depth,
        false,
        parse_budget,
        inst_budget,
        &mut max_depth_reached,
    )?;
    *cursor_pos = cur.pos;
    Ok((nodes, max_depth_reached))
}

fn parse_node_sequence(
    cur: &mut Cursor<'_>,
    cache: &mut ChunkCache,
    depth: usize,
    stop_on_close_element: bool,
    parse_budget: &mut BinXmlBudget,
    inst_budget: &mut BinXmlBudget,
    max_depth_reached: &mut usize,
) -> Result<Vec<AstNode>, ForensicError> {
    if depth >= MAX_BINXML_DEPTH {
        return Err(ForensicError::parse(
            "BinXML",
            format!("BinXML element nesting depth exceeded {MAX_BINXML_DEPTH}"),
        ));
    }
    *max_depth_reached = (*max_depth_reached).max(depth);
    let mut nodes = Vec::new();

    while cur.remaining() > 0 {
        let tok = cur.read_u8()?;
        match tok {
            0x00 => {
                // EndOfStream
                break;
            }
            0x04 if stop_on_close_element => {
                // CloseElementTag
                break;
            }
            0x01 | 0x41 => {
                // OpenStartElementTag
                let has_attrs = (tok & 0x40) != 0;
                let dependency_id = cur.read_u16()?;
                let _data_size = cur.read_u32()?;
                let name_offset = cur.read_u32()?;
                let elem_name = resolve_name(cur, name_offset, cache)?;

                let mut attributes = Vec::new();
                if has_attrs {
                    let attr_list_size = cur.read_u32()? as usize;
                    let attr_end = cur
                        .pos
                        .checked_add(attr_list_size)
                        .ok_or_else(|| ForensicError::parse("BinXML", "attribute list overflow"))?;
                    if attr_end > cur.end {
                        return Err(ForensicError::parse("BinXML", "attribute list exceeds bounds"));
                    }
                    let mut attr_cur = Cursor::new(cur.chunk, cur.pos, attr_end)?;
                    while attr_cur.remaining() > 0 {
                        let attr_tok = attr_cur.read_u8()?;
                        if attr_tok != 0x06 && attr_tok != 0x46 {
                            return Err(ForensicError::parse(
                                "BinXML",
                                format!("unexpected attribute token 0x{attr_tok:02x} at {}", attr_cur.pos - 1),
                            ));
                        }
                        let attr_name_off = attr_cur.read_u32()?;
                        let attr_name = resolve_name(&mut attr_cur, attr_name_off, cache)?;
                        parse_budget.consume(1, attr_name.len())?;
                        let frags = parse_attr_value_frags(&mut attr_cur, cache, parse_budget)?;
                        attributes.push((attr_name, frags));
                    }
                    cur.pos = attr_end;
                }

                let next_tok = cur.read_u8()?;
                let children = match next_tok {
                    0x02 => {
                        // CloseStartElementTag -> parse children until 0x04
                        parse_node_sequence(
                            cur,
                            cache,
                            depth + 1,
                            true,
                            parse_budget,
                            inst_budget,
                            max_depth_reached,
                        )?
                    }
                    0x03 => {
                        // CloseEmptyElementTag
                        Vec::new()
                    }
                    other => {
                        return Err(ForensicError::parse(
                            "BinXML",
                            format!("expected CloseStartElementTag (0x02/0x03), got 0x{other:02x}"),
                        ));
                    }
                };

                parse_budget.consume(1, elem_name.len())?;
                nodes.push(AstNode::Element {
                    name: elem_name,
                    dependency_id,
                    attributes,
                    children,
                });
            }
            0x05 | 0x45 => {
                // Value literal
                let s = read_inline_value(cur)?;
                parse_budget.consume(1, s.len())?;
                nodes.push(AstNode::Frag(AstFrag::Text(s)));
            }
            0x07 | 0x47 => {
                // CDATASection
                let num_chars = usize::from(cur.read_u16()?);
                let text = cur.read_utf16_chars(num_chars)?;
                parse_budget.consume(1, text.len())?;
                nodes.push(AstNode::Frag(AstFrag::CData(text)));
            }
            0x08 | 0x48 => {
                // CharRef
                let code = cur.read_u16()?;
                if let Some(ch) = char::from_u32(u32::from(code)) {
                    let s = ch.to_string();
                    parse_budget.consume(1, s.len())?;
                    nodes.push(AstNode::Frag(AstFrag::Text(s)));
                }
            }
            0x09 | 0x49 => {
                // EntityRef
                let name_off = cur.read_u32()?;
                let name = resolve_name(cur, name_off, cache)?;
                let resolved = resolve_entity_name(&name);
                parse_budget.consume(1, resolved.len())?;
                nodes.push(AstNode::Frag(AstFrag::Text(resolved)));
            }
            0x0A => {
                // PITarget
                let name_off = cur.read_u32()?;
                let _ = resolve_name(cur, name_off, cache)?;
            }
            0x0B => {
                // PIData
                let num_chars = usize::from(cur.read_u16()?);
                let _ = cur.read_utf16_chars(num_chars)?;
            }
            0x0C => {
                // TemplateInstance
                let _version = cur.read_u8()?;
                let _template_id = cur.read_u32()?;
                let template_offset = cur.read_u32()?;
                let (tpl_nodes, tpl_max_depth) =
                    resolve_template(cur, template_offset, cache, depth + 1, parse_budget, inst_budget)?;
                *max_depth_reached = (*max_depth_reached).max(tpl_max_depth);
                let num_subs = cur.read_u32()? as usize;
                let desc_bytes = num_subs
                    .checked_mul(4)
                    .ok_or_else(|| ForensicError::parse("BinXML", "substitution count overflow"))?;
                if desc_bytes > cur.remaining() {
                    return Err(ForensicError::parse(
                        "BinXML",
                        format!("substitution array ({num_subs} entries) exceeds remaining bytes"),
                    ));
                }
                let mut specs = Vec::with_capacity(num_subs);
                for _ in 0..num_subs {
                    let size = usize::from(cur.read_u16()?);
                    let value_type = cur.read_u8()?;
                    let _reserved = cur.read_u8()?;
                    specs.push((size, value_type));
                }

                let mut subs = Vec::with_capacity(num_subs);
                for (size, value_type) in specs {
                    let payload_start = cur.pos;
                    let payload_end = payload_start
                        .checked_add(size)
                        .ok_or_else(|| ForensicError::parse("BinXML", "substitution payload overflow"))?;
                    if payload_end > cur.end {
                        return Err(ForensicError::parse(
                            "BinXML",
                            format!("substitution payload ({size} bytes) exceeds bounds"),
                        ));
                    }
                    cur.pos = payload_end;
                    let (val, sub_max_depth) = decode_typed_value(
                        cur.chunk,
                        payload_start,
                        payload_end,
                        value_type,
                        cache,
                        depth + 1,
                        parse_budget,
                        inst_budget,
                    )?;
                    *max_depth_reached = (*max_depth_reached).max(sub_max_depth);
                    subs.push(val);
                }

                parse_budget.consume(1, 0)?;
                nodes.push(AstNode::SubTemplate { nodes: tpl_nodes, subs });
            }
            0x0D => {
                // NormalSubstitution
                let sub_id = cur.read_u16()?;
                let _val_type = cur.read_u8()?;
                parse_budget.consume(1, 0)?;
                nodes.push(AstNode::Frag(AstFrag::Sub {
                    id: sub_id,
                    optional: false,
                }));
            }
            0x0E => {
                // OptionalSubstitution
                let sub_id = cur.read_u16()?;
                let _val_type = cur.read_u8()?;
                parse_budget.consume(1, 0)?;
                nodes.push(AstNode::Frag(AstFrag::Sub {
                    id: sub_id,
                    optional: true,
                }));
            }
            0x0F => {
                // Nested FragmentHeader
                let _major = cur.read_u8()?;
                let _minor = cur.read_u8()?;
                let _flags = cur.read_u8()?;
            }
            other => {
                return Err(ForensicError::parse(
                    "BinXML",
                    format!("unknown BinXML token 0x{other:02x} at chunk offset {}", cur.pos - 1),
                ));
            }
        }
    }

    Ok(nodes)
}

fn parse_attr_value_frags(
    cur: &mut Cursor<'_>,
    cache: &mut ChunkCache,
    parse_budget: &mut BinXmlBudget,
) -> Result<Vec<AstFrag>, ForensicError> {
    let mut frags = Vec::new();
    loop {
        if cur.remaining() == 0 {
            break;
        }
        let tok = cur.read_u8()?;
        let more_data = (tok & 0x40) != 0;
        match tok {
            0x05 | 0x45 => {
                let s = read_inline_value(cur)?;
                parse_budget.consume(1, s.len())?;
                frags.push(AstFrag::Text(s));
            }
            0x07 | 0x47 => {
                let num_chars = usize::from(cur.read_u16()?);
                let s = cur.read_utf16_chars(num_chars)?;
                parse_budget.consume(1, s.len())?;
                frags.push(AstFrag::CData(s));
            }
            0x08 | 0x48 => {
                let code = cur.read_u16()?;
                if let Some(ch) = char::from_u32(u32::from(code)) {
                    let s = ch.to_string();
                    parse_budget.consume(1, s.len())?;
                    frags.push(AstFrag::Text(s));
                }
            }
            0x09 | 0x49 => {
                let name_off = cur.read_u32()?;
                let name = resolve_name(cur, name_off, cache)?;
                let resolved = resolve_entity_name(&name);
                parse_budget.consume(1, resolved.len())?;
                frags.push(AstFrag::Text(resolved));
            }
            0x0D | 0x4D => {
                let id = cur.read_u16()?;
                let _val_type = cur.read_u8()?;
                parse_budget.consume(1, 0)?;
                frags.push(AstFrag::Sub { id, optional: false });
            }
            0x0E | 0x4E => {
                let id = cur.read_u16()?;
                let _val_type = cur.read_u8()?;
                parse_budget.consume(1, 0)?;
                frags.push(AstFrag::Sub { id, optional: true });
            }
            other => {
                return Err(ForensicError::parse(
                    "BinXML",
                    format!("unexpected attribute value token 0x{other:02x} at {}", cur.pos - 1),
                ));
            }
        }
        if !more_data {
            break;
        }
    }
    Ok(frags)
}

fn read_inline_value(cur: &mut Cursor<'_>) -> Result<String, ForensicError> {
    let val_type = cur.read_u8()?;
    match val_type {
        0x00 => Ok(String::new()),
        0x01 => {
            let num_chars = usize::from(cur.read_u16()?);
            cur.read_utf16_chars(num_chars)
        }
        0x02 => {
            let len = usize::from(cur.read_u16()?);
            let bytes = cur.read_bytes(len)?;
            Ok(String::from_utf8_lossy(bytes).trim_end_matches('\0').to_string())
        }
        0x03 => Ok((cur.read_u8()? as i8).to_string()),
        0x04 => Ok(cur.read_u8()?.to_string()),
        0x05 => {
            let b = cur.read_bytes(2)?;
            Ok(i16::from_le_bytes([b[0], b[1]]).to_string())
        }
        0x06 => Ok(cur.read_u16()?.to_string()),
        0x07 => {
            let b = cur.read_bytes(4)?;
            Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string())
        }
        0x08 => Ok(cur.read_u32()?.to_string()),
        0x09 => {
            let b = cur.read_bytes(8)?;
            Ok(i64::from_le_bytes(b.try_into().unwrap_or([0; 8])).to_string())
        }
        0x0A => {
            let b = cur.read_bytes(8)?;
            Ok(u64::from_le_bytes(b.try_into().unwrap_or([0; 8])).to_string())
        }
        0x0B => {
            let b = cur.read_bytes(4)?;
            Ok(f32::from_le_bytes([b[0], b[1], b[2], b[3]]).to_string())
        }
        0x0C => {
            let b = cur.read_bytes(8)?;
            Ok(f64::from_le_bytes(b.try_into().unwrap_or([0; 8])).to_string())
        }
        0x0D => {
            let b = cur.read_bytes(4)?;
            Ok((u32::from_le_bytes([b[0], b[1], b[2], b[3]]) != 0).to_string())
        }
        0x0E => {
            let len = usize::from(cur.read_u16()?);
            let b = cur.read_bytes(len)?;
            Ok(bytes_to_hex_lower(b))
        }
        0x0F => {
            let b = cur.read_bytes(16)?;
            parse_guid_le_braced(b)
        }
        0x11 => {
            let b = cur.read_bytes(8)?;
            let ft = u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
            Ok(format_filetime_or_raw(ft))
        }
        0x12 => {
            let b = cur.read_bytes(16)?;
            Ok(format_systemtime(b))
        }
        0x13 => {
            let len = usize::from(cur.read_u16()?);
            let b = cur.read_bytes(len)?;
            parse_sid(b)
        }
        0x14 => Ok(format!("0x{:x}", cur.read_u32()?)),
        0x15 => {
            let b = cur.read_bytes(8)?;
            let v = u64::from_le_bytes(b.try_into().unwrap_or([0; 8]));
            Ok(format!("0x{v:x}"))
        }
        other => Err(ForensicError::parse(
            "BinXML",
            format!("unsupported inline Value type 0x{other:02x}"),
        )),
    }
}

fn cache_parsed_name(cache: &mut ChunkCache, name_offset: u32, text: String) -> Result<String, ForensicError> {
    let prev_bytes = cache.names.get(&name_offset).map_or(0, String::len);
    let next_cached_bytes = cache
        .total_cached_bytes
        .saturating_sub(prev_bytes)
        .checked_add(text.len())
        .ok_or_else(|| ForensicError::parse("BinXML", "chunk name cache byte budget overflow"))?;
    if next_cached_bytes > MAX_CHUNK_CACHED_BYTES {
        return Err(ForensicError::parse(
            "BinXML",
            format!("chunk name cache byte budget exceeded {MAX_CHUNK_CACHED_BYTES}"),
        ));
    }
    cache.total_cached_bytes = next_cached_bytes;
    cache.names.insert(name_offset, text.clone());
    Ok(text)
}

fn resolve_name(cur: &mut Cursor<'_>, name_offset: u32, cache: &mut ChunkCache) -> Result<String, ForensicError> {
    let off = name_offset as usize;
    if off == cur.pos {
        let name = read_name_struct(cur.chunk, off, cur.end)?;
        let total_len = name
            .utf16_len
            .checked_mul(2)
            .and_then(|b| b.checked_add(10))
            .ok_or_else(|| ForensicError::parse("BinXML", "Name length overflow"))?;
        cur.pos = off
            .checked_add(total_len)
            .ok_or_else(|| ForensicError::parse("BinXML", "Name offset overflow"))?;
        return cache_parsed_name(cache, name_offset, name.text);
    }

    if let Some(cached) = cache.names.get(&name_offset) {
        return Ok(cached.clone());
    }

    if off < CHUNK_HEADER_END || off >= cur.chunk.len() {
        return Err(ForensicError::parse(
            "BinXML",
            format!("out-of-bounds Name offset 0x{name_offset:x}"),
        ));
    }

    let name = read_name_struct(cur.chunk, off, cur.chunk.len())?;
    cache_parsed_name(cache, name_offset, name.text)
}

struct ParsedName {
    text: String,
    utf16_len: usize,
}

fn read_name_struct(chunk: &[u8], off: usize, limit: usize) -> Result<ParsedName, ForensicError> {
    if off.checked_add(10).is_none_or(|end| end > limit) {
        return Err(ForensicError::parse(
            "BinXML",
            format!("truncated Name header at chunk offset 0x{off:x}"),
        ));
    }
    let num_chars = usize::from(u16::from_le_bytes([chunk[off + 6], chunk[off + 7]]));
    let byte_len = num_chars
        .checked_mul(2)
        .ok_or_else(|| ForensicError::parse("BinXML", "Name UTF-16 length overflow"))?;
    let total_end = off
        .checked_add(10)
        .and_then(|v| v.checked_add(byte_len))
        .ok_or_else(|| ForensicError::parse("BinXML", "Name length overflow"))?;
    if total_end > limit {
        return Err(ForensicError::parse(
            "BinXML",
            format!("truncated Name string ({num_chars} chars) at chunk offset 0x{off:x}"),
        ));
    }
    let text = read_utf16_le(&chunk[off + 8..off + 8 + byte_len]);
    Ok(ParsedName {
        text,
        utf16_len: num_chars,
    })
}

fn cache_parsed_template(
    cache: &mut ChunkCache,
    template_offset: u32,
    nodes: &[AstNode],
    max_depth: usize,
) -> Result<(), ForensicError> {
    let meas = measure_ast(nodes);
    let prev_nodes = cache.templates.get(&template_offset).map_or(0, |t| t.node_count);
    let prev_bytes = cache.templates.get(&template_offset).map_or(0, |t| t.byte_size);

    let next_cached_nodes = cache
        .total_cached_nodes
        .saturating_sub(prev_nodes)
        .checked_add(meas.node_count)
        .ok_or_else(|| ForensicError::parse("BinXML", "chunk template cache node count overflow"))?;
    if next_cached_nodes > MAX_CHUNK_CACHED_NODES {
        return Err(ForensicError::parse(
            "BinXML",
            format!("chunk template cache node budget exceeded {MAX_CHUNK_CACHED_NODES}"),
        ));
    }

    let next_cached_bytes = cache
        .total_cached_bytes
        .saturating_sub(prev_bytes)
        .checked_add(meas.byte_size)
        .ok_or_else(|| ForensicError::parse("BinXML", "chunk template cache byte budget overflow"))?;
    if next_cached_bytes > MAX_CHUNK_CACHED_BYTES {
        return Err(ForensicError::parse(
            "BinXML",
            format!("chunk template cache byte budget exceeded {MAX_CHUNK_CACHED_BYTES}"),
        ));
    }

    cache.templates.insert(
        template_offset,
        CachedTemplate {
            nodes: nodes.to_vec(),
            max_depth,
            node_count: meas.node_count,
            byte_size: meas.byte_size,
        },
    );
    cache.total_cached_nodes = next_cached_nodes;
    cache.total_cached_bytes = next_cached_bytes;
    Ok(())
}

fn resolve_template(
    cur: &mut Cursor<'_>,
    template_offset: u32,
    cache: &mut ChunkCache,
    depth: usize,
    parse_budget: &mut BinXmlBudget,
    inst_budget: &mut BinXmlBudget,
) -> Result<(Vec<AstNode>, usize), ForensicError> {
    if depth >= MAX_BINXML_DEPTH {
        return Err(ForensicError::parse(
            "BinXML",
            format!("template recursion depth exceeded {MAX_BINXML_DEPTH}"),
        ));
    }

    let off = template_offset as usize;
    if off == cur.pos {
        let Some(body_start) = off.checked_add(24).filter(|&end| end <= cur.end) else {
            return Err(ForensicError::parse(
                "BinXML",
                format!("truncated inline TemplateDefinition at 0x{off:x}"),
            ));
        };
        let data_size = u32::from_le_bytes([
            cur.chunk[off + 20],
            cur.chunk[off + 21],
            cur.chunk[off + 22],
            cur.chunk[off + 23],
        ]) as usize;
        let body_end = body_start
            .checked_add(data_size)
            .ok_or_else(|| ForensicError::parse("BinXML", "template data_size overflow"))?;
        if body_end > cur.end {
            return Err(ForensicError::parse(
                "BinXML",
                format!("inline TemplateDefinition body exceeds bounds at 0x{off:x}"),
            ));
        }
        let mut tpl_pos = body_start;
        let (nodes, max_depth_reached) = parse_ast_fragment(
            cur.chunk,
            &mut tpl_pos,
            body_end,
            cache,
            depth + 1,
            parse_budget,
            inst_budget,
        )?;
        cur.pos = body_end;
        let rel_max_depth = max_depth_reached.saturating_sub(depth);
        cache_parsed_template(cache, template_offset, &nodes, rel_max_depth)?;
        return Ok((nodes, max_depth_reached));
    }

    if let Some(cached) = cache.templates.get(&template_offset) {
        let combined_depth = depth
            .checked_add(cached.max_depth)
            .ok_or_else(|| ForensicError::parse("BinXML", "cached template depth overflow"))?;
        if combined_depth >= MAX_BINXML_DEPTH {
            return Err(ForensicError::parse(
                "BinXML",
                format!("cached template nesting depth exceeded {MAX_BINXML_DEPTH}"),
            ));
        }
        parse_budget.consume(cached.node_count, cached.byte_size)?;
        return Ok((cached.nodes.clone(), combined_depth));
    }

    if off < CHUNK_HEADER_END || off.checked_add(24).is_none_or(|end| end > cur.chunk.len()) {
        return Err(ForensicError::parse(
            "BinXML",
            format!("out-of-bounds TemplateDefinition offset 0x{template_offset:x}"),
        ));
    }

    let data_size = u32::from_le_bytes([
        cur.chunk[off + 20],
        cur.chunk[off + 21],
        cur.chunk[off + 22],
        cur.chunk[off + 23],
    ]) as usize;
    let body_start = off + 24;
    let body_end = body_start
        .checked_add(data_size)
        .ok_or_else(|| ForensicError::parse("BinXML", "template data_size overflow"))?;
    if body_end > cur.chunk.len() {
        return Err(ForensicError::parse(
            "BinXML",
            format!("cached TemplateDefinition body exceeds chunk bounds at 0x{off:x}"),
        ));
    }
    let mut tpl_pos = body_start;
    let (nodes, max_depth_reached) = parse_ast_fragment(
        cur.chunk,
        &mut tpl_pos,
        body_end,
        cache,
        depth + 1,
        parse_budget,
        inst_budget,
    )?;
    let rel_max_depth = max_depth_reached.saturating_sub(depth);
    cache_parsed_template(cache, template_offset, &nodes, rel_max_depth)?;
    Ok((nodes, max_depth_reached))
}

#[allow(clippy::too_many_arguments)]
fn decode_typed_value(
    chunk: &[u8],
    start: usize,
    end: usize,
    value_type: u8,
    cache: &mut ChunkCache,
    depth: usize,
    parse_budget: &mut BinXmlBudget,
    inst_budget: &mut BinXmlBudget,
) -> Result<(BinXmlValue, usize), ForensicError> {
    let payload = &chunk[start..end];
    if value_type == 0x00 || (payload.is_empty() && value_type != 0x01 && value_type != 0x02) {
        parse_budget.consume(1, std::mem::size_of::<BinXmlValue>())?;
        return Ok((BinXmlValue::Null, depth));
    }

    if (value_type & 0x80) != 0 {
        let base = value_type & 0x7F;
        let val = decode_array_value(payload, base)?;
        let meas = measure_binxml_value(&val);
        parse_budget.consume(meas.node_count, meas.byte_size)?;
        return Ok((val, depth));
    }

    let val = match value_type {
        0x01 => BinXmlValue::Scalar(read_utf16_le(payload).trim_end_matches('\0').to_string()),
        0x02 => BinXmlValue::Scalar(String::from_utf8_lossy(payload).trim_end_matches('\0').to_string()),
        0x03 => BinXmlValue::Scalar((payload[0] as i8).to_string()),
        0x04 => BinXmlValue::Scalar(payload[0].to_string()),
        0x05 if payload.len() >= 2 => BinXmlValue::Scalar(i16::from_le_bytes([payload[0], payload[1]]).to_string()),
        0x06 if payload.len() >= 2 => BinXmlValue::Scalar(u16::from_le_bytes([payload[0], payload[1]]).to_string()),
        0x07 if payload.len() >= 4 => {
            BinXmlValue::Scalar(i32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]).to_string())
        }
        0x08 if payload.len() >= 4 => {
            BinXmlValue::Scalar(u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]).to_string())
        }
        0x09 if payload.len() >= 8 => {
            BinXmlValue::Scalar(i64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8])).to_string())
        }
        0x0A if payload.len() >= 8 => {
            BinXmlValue::Scalar(u64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8])).to_string())
        }
        0x0B if payload.len() >= 4 => {
            BinXmlValue::Scalar(f32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]).to_string())
        }
        0x0C if payload.len() >= 8 => {
            BinXmlValue::Scalar(f64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8])).to_string())
        }
        0x0D => {
            let b = if payload.len() >= 4 {
                u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]) != 0
            } else {
                payload[0] != 0
            };
            BinXmlValue::Scalar(b.to_string())
        }
        0x0E => BinXmlValue::Scalar(bytes_to_hex_lower(payload)),
        0x0F if payload.len() >= 16 => BinXmlValue::Scalar(parse_guid_le_braced(&payload[..16])?),
        0x10 => {
            if payload.len() >= 8 {
                let v = u64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]));
                BinXmlValue::Scalar(v.to_string())
            } else if payload.len() >= 4 {
                let v = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
                BinXmlValue::Scalar(v.to_string())
            } else {
                BinXmlValue::Scalar(bytes_to_hex_lower(payload))
            }
        }
        0x11 if payload.len() >= 8 => {
            let ft = u64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]));
            BinXmlValue::Scalar(format_filetime_or_raw(ft))
        }
        0x12 if payload.len() >= 16 => BinXmlValue::Scalar(format_systemtime(payload)),
        0x13 => BinXmlValue::Scalar(parse_sid(payload)?),
        0x14 if payload.len() >= 4 => {
            let v = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
            BinXmlValue::Scalar(format!("0x{v:x}"))
        }
        0x15 if payload.len() >= 8 => {
            let v = u64::from_le_bytes(payload[..8].try_into().unwrap_or([0; 8]));
            BinXmlValue::Scalar(format!("0x{v:x}"))
        }
        0x21 => {
            let (nodes, max_depth_reached) =
                decode_fragment_nodes(chunk, start, end, cache, depth + 1, parse_budget, inst_budget)?;
            return Ok((BinXmlValue::XmlNodes(nodes), max_depth_reached));
        }
        _ => BinXmlValue::Scalar(bytes_to_hex_lower(payload)),
    };
    if let BinXmlValue::Scalar(ref s) = val {
        parse_budget.consume(1, s.len())?;
    }
    Ok((val, depth))
}

fn decode_array_value(payload: &[u8], base_type: u8) -> Result<BinXmlValue, ForensicError> {
    if payload.is_empty() {
        return Ok(BinXmlValue::Array(Vec::new()));
    }
    match base_type {
        0x01 => {
            let full = read_utf16_le(payload);
            let items: Vec<String> = full.split('\0').filter(|s| !s.is_empty()).map(str::to_string).collect();
            Ok(BinXmlValue::Array(items))
        }
        0x02 => {
            let full = String::from_utf8_lossy(payload);
            let items: Vec<String> = full.split('\0').filter(|s| !s.is_empty()).map(str::to_string).collect();
            Ok(BinXmlValue::Array(items))
        }
        0x03 => Ok(BinXmlValue::Array(
            payload.iter().map(|&b| (b as i8).to_string()).collect(),
        )),
        0x04 => Ok(BinXmlValue::Array(payload.iter().map(|b| b.to_string()).collect())),
        0x05 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| i16::from_le_bytes(*c).to_string())
                .collect(),
        )),
        0x06 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c).to_string())
                .collect(),
        )),
        0x07 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| i32::from_le_bytes(*c).to_string())
                .collect(),
        )),
        0x08 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c).to_string())
                .collect(),
        )),
        0x09 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| i64::from_le_bytes(*c).to_string())
                .collect(),
        )),
        0x0A => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| u64::from_le_bytes(*c).to_string())
                .collect(),
        )),
        0x0F => {
            let mut out = Vec::new();
            for c in payload.as_chunks::<16>().0 {
                out.push(parse_guid_le_braced(c)?);
            }
            Ok(BinXmlValue::Array(out))
        }
        0x11 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| format_filetime_or_raw(u64::from_le_bytes(*c)))
                .collect(),
        )),
        0x14 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| format!("0x{:x}", u32::from_le_bytes(*c)))
                .collect(),
        )),
        0x15 => Ok(BinXmlValue::Array(
            payload
                .as_chunks::<8>()
                .0
                .iter()
                .map(|c| format!("0x{:x}", u64::from_le_bytes(*c)))
                .collect(),
        )),
        _ => Ok(BinXmlValue::Scalar(bytes_to_hex_lower(payload))),
    }
}

fn format_filetime_or_raw(ft: u64) -> String {
    if let Some(dt) = filetime_to_utc(ft) {
        dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
    } else {
        ft.to_string()
    }
}

fn format_systemtime(payload: &[u8]) -> String {
    let year = i32::from(u16::from_le_bytes([payload[0], payload[1]]));
    let month = u32::from(u16::from_le_bytes([payload[2], payload[3]]));
    let day = u32::from(u16::from_le_bytes([payload[6], payload[7]]));
    let hour = u32::from(u16::from_le_bytes([payload[8], payload[9]]));
    let min = u32::from(u16::from_le_bytes([payload[10], payload[11]]));
    let sec = u32::from(u16::from_le_bytes([payload[12], payload[13]]));
    let ms = u32::from(u16::from_le_bytes([payload[14], payload[15]]));

    if let Some(date) = NaiveDate::from_ymd_opt(year, month, day)
        && let Some(ndt) = date.and_hms_milli_opt(hour, min, sec, ms)
    {
        let dt: DateTime<Utc> = ndt.and_utc();
        return dt.to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true);
    }
    let mut s = String::new();
    let _ = write!(s, "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{ms:03}Z");
    s
}

fn resolve_entity_name(name: &str) -> String {
    match name {
        "amp" => "&".to_string(),
        "lt" => "<".to_string(),
        "gt" => ">".to_string(),
        "quot" => "\"".to_string(),
        "apos" => "'".to_string(),
        other => format!("&{other};"),
    }
}

#[cfg(test)]
mod tests;
