use forensics2rust_core::{DiagnosticWarning, ForensicError, WarningSeverity};
use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout, Unaligned};

use super::header::PageFormat;

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
pub struct PageHeaderRaw {
    pub checksum: U64,
    pub dbtime_dirtied: U64,
    pub pgno_prev: U32,
    pub pgno_next: U32,
    pub objid_fdp: U32,
    pub cb_free: U16,
    pub cb_uncommitted_free: U16,
    pub ib_mic_free: U16,
    pub itag_state: U16,
    pub flags: U32,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct PageHeaderLargeExtRaw {
    _reserved: [u8; 24],
    pgno_this: U64,
    _tail: [u8; 8],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, FromBytes, IntoBytes, KnownLayout, Immutable, Unaligned)]
struct PageTagRaw {
    size_word: U16,
    offset_word: U16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageFlags(pub u32);

impl PageFlags {
    pub const ROOT: u32 = 0x0001;
    pub const LEAF: u32 = 0x0002;
    pub const PARENT: u32 = 0x0004;
    pub const EMPTY: u32 = 0x0008;
    pub const REPAIR: u32 = 0x0010;
    pub const SPACE_TREE: u32 = 0x0020;
    pub const INDEX: u32 = 0x0040;
    pub const LONG_VALUE: u32 = 0x0080;
    pub const PRIMARY: u32 = 0x0400;
    pub const PRE_INIT: u32 = 0x1000;
    pub const NEW_RECORD_FORMAT: u32 = 0x2000;
    pub const SCRUBBED: u32 = 0x4000;
    pub const NEW_CHECKSUM: u32 = 0x8000;

    pub fn has(self, mask: u32) -> bool {
        (self.0 & mask) != 0
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TagFlags(pub u8);

impl TagFlags {
    pub const VERSION: u8 = 0x01;
    pub const DERIVED: u8 = 0x02;
    pub const COMMON: u8 = 0x04;

    pub fn has(self, mask: u8) -> bool {
        (self.0 & mask) != 0
    }

    pub fn is_versioned(self) -> bool {
        self.has(Self::VERSION)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageHeader {
    pub checksum: u64,
    pub dbtime_dirtied: u64,
    pub pgno_prev: u32,
    pub pgno_next: u32,
    pub objid_fdp: u32,
    pub cb_free: u16,
    pub cb_uncommitted_free: u16,
    pub ib_mic_free: u16,
    pub itag_state: u16,
    pub tag_count: usize,
    pub flags: PageFlags,
    pub pgno_this: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageTag {
    pub itag: usize,
    pub abs_offset: usize,
    pub size: usize,
    pub flags: TagFlags,
    pub valid: bool,
}

pub struct ParsedPage<'a> {
    pub pgno: u32,
    pub format: PageFormat,
    pub header: PageHeader,
    pub tags: Vec<PageTag>,
    pub raw: &'a [u8],
}

impl<'a> ParsedPage<'a> {
    pub fn tag_slice(&self, itag: usize) -> Option<&'a [u8]> {
        let tag = self.tags.get(itag)?;
        if !tag.valid || tag.size == 0 {
            return None;
        }
        self.raw.get(tag.abs_offset..tag.abs_offset + tag.size)
    }
}

pub fn page_slice(data: &[u8], page_size: u32, pgno: u32) -> Result<&[u8], ForensicError> {
    if pgno == 0 {
        return Err(ForensicError::parse("ESE page", "logical page number 0 is invalid"));
    }
    let ps = page_size as usize;
    let start = (pgno as usize)
        .checked_add(1)
        .and_then(|n| n.checked_mul(ps))
        .ok_or_else(|| ForensicError::parse("ESE page", format!("page {pgno} offset overflow")))?;
    let end = start
        .checked_add(ps)
        .ok_or_else(|| ForensicError::parse("ESE page", format!("page {pgno} end overflow")))?;
    data.get(start..end).ok_or_else(|| {
        ForensicError::parse(
            "ESE page",
            format!(
                "page {pgno} out of bounds (offset {start}..{end}, file len {})",
                data.len()
            ),
        )
    })
}

pub fn parse_page<'a>(
    data: &'a [u8],
    page_size: u32,
    format: PageFormat,
    pgno: u32,
    warnings: &mut Vec<DiagnosticWarning>,
) -> Result<ParsedPage<'a>, ForensicError> {
    let raw = page_slice(data, page_size, pgno)?;
    let header_len = format.header_len();
    if raw.len() < header_len {
        return Err(ForensicError::parse(
            "ESE page",
            format!("page {pgno} shorter than header ({} < {header_len})", raw.len()),
        ));
    }

    let (hdr_raw, rest) = PageHeaderRaw::ref_from_prefix(raw)
        .map_err(|_| ForensicError::parse("ESE page", format!("page {pgno} failed to map 40-byte header")))?;
    let checksum = hdr_raw.checksum.get();
    let dbtime_dirtied = hdr_raw.dbtime_dirtied.get();
    let pgno_prev = hdr_raw.pgno_prev.get();
    let pgno_next = hdr_raw.pgno_next.get();
    let objid_fdp = hdr_raw.objid_fdp.get();
    let cb_free = hdr_raw.cb_free.get();
    let cb_uncommitted_free = hdr_raw.cb_uncommitted_free.get();
    let ib_mic_free = hdr_raw.ib_mic_free.get();
    let itag_state = hdr_raw.itag_state.get();
    let tag_count = (itag_state & 0x0FFF) as usize;
    let flags = PageFlags(hdr_raw.flags.get());
    let pgno_this = if format == PageFormat::Large {
        let (ext_raw, _) = PageHeaderLargeExtRaw::ref_from_prefix(rest)
            .map_err(|_| ForensicError::parse("ESE page", format!("page {pgno} failed to map 80-byte large header")))?;
        #[allow(clippy::cast_possible_truncation)]
        Some(ext_raw.pgno_this.get() as u32)
    } else {
        None
    };

    let max_tag_bytes = raw.len().saturating_sub(header_len);
    if tag_count * 4 > max_tag_bytes {
        return Err(ForensicError::parse(
            "ESE page",
            format!("page {pgno} tag_count {tag_count} exceeds page capacity"),
        ));
    }

    let tag_array_start = raw.len() - tag_count * 4;
    let mut tags = Vec::with_capacity(tag_count);
    for itag in 0..tag_count {
        let tag_pos = raw.len() - 4 * (itag + 1);
        let tag_raw = PageTagRaw::ref_from_bytes(&raw[tag_pos..tag_pos + 4])
            .map_err(|_| ForensicError::parse("ESE page", format!("page {pgno} failed to map tag {itag}")))?;
        let size_word = tag_raw.size_word.get();
        let offset_word = tag_raw.offset_word.get();

        let (size, rel_offset, tag_flags) = match format {
            PageFormat::Small => (
                (size_word & 0x1FFF) as usize,
                (offset_word & 0x1FFF) as usize,
                TagFlags(((offset_word >> 13) & 0x07) as u8),
            ),
            PageFormat::Large => {
                let sz = (size_word & 0x7FFF) as usize;
                let off = (offset_word & 0x7FFF) as usize;
                let abs = header_len + off;
                let fl = if sz >= 2 && abs + 2 <= tag_array_start {
                    let first_u16 = u16::from_le_bytes([raw[abs], raw[abs + 1]]);
                    TagFlags(((first_u16 >> 13) & 0x07) as u8)
                } else {
                    TagFlags(0)
                };
                (sz, off, fl)
            }
        };

        let abs_offset = header_len + rel_offset;
        let end_ok = abs_offset.checked_add(size).is_some_and(|end| end <= tag_array_start);
        if size > 0 && !end_ok {
            warnings.push(DiagnosticWarning {
                severity: WarningSeverity::Warn,
                tool_id: "srum.db".to_string(),
                source: format!("ESE page {pgno}"),
                message: format!(
                    "tag {itag} out of bounds (offset {abs_offset} + size {size} > {tag_array_start}); skipping"
                ),
            });
        }

        tags.push(PageTag {
            itag,
            abs_offset,
            size,
            flags: tag_flags,
            valid: size == 0 || end_ok,
        });
    }

    Ok(ParsedPage {
        pgno,
        format,
        header: PageHeader {
            checksum,
            dbtime_dirtied,
            pgno_prev,
            pgno_next,
            objid_fdp,
            cb_free,
            cb_uncommitted_free,
            ib_mic_free,
            itag_state,
            tag_count,
            flags,
            pgno_this,
        },
        tags,
        raw,
    })
}
