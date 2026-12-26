use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use forensics2rust_core::{DiagnosticWarning, ForensicError, WarningSeverity};

use super::btree::{WalkOptions, walk_btree};
use super::compress::{DecompressOutcome, decompress_ese_value, is_known_ese_compression_header};
use super::header::EseHeader;

/// Upper bound (16 MiB) on reassembled ESE LongValue payloads to guard against OOM from malicious B-trees.
pub const MAX_LONG_VALUE_BYTES: usize = 16 * 1024 * 1024;
/// Upper bound (64 MiB) on memoized LongValue cache entries per table read.
pub const MAX_LONG_VALUE_CACHE_BYTES: usize = 64 * 1024 * 1024;
/// Upper bound (256 MiB) on cumulative materialized LongValue bytes across a single table read.
pub const MAX_TABLE_MATERIALIZED_BYTES: usize = 256 * 1024 * 1024;

#[derive(Debug, Default)]
struct LvCache {
    entries: BTreeMap<(u64, bool, bool), ResolvedLongValue>,
    bytes_used: usize,
}

fn charge_table_budget(
    budget: Option<&AtomicUsize>,
    bytes: usize,
    lid: u64,
    warnings: &mut Vec<DiagnosticWarning>,
) -> Result<(), ForensicError> {
    let Some(used) = budget else {
        return Ok(());
    };
    let prev = used.fetch_add(bytes, Ordering::Relaxed);
    if prev
        .checked_add(bytes)
        .is_none_or(|total| total > MAX_TABLE_MATERIALIZED_BYTES)
    {
        let message = format!(
            "table LongValue materialization exceeded safety cap {MAX_TABLE_MATERIALIZED_BYTES} bytes at LID {lid}"
        );
        warnings.push(DiagnosticWarning {
            severity: WarningSeverity::Warn,
            tool_id: "srum.db".to_string(),
            source: format!("ESE LV {lid}"),
            message: message.clone(),
        });
        return Err(ForensicError::parse("ESE-LV", message));
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct ResolvedLongValue {
    pub bytes: Vec<u8>,
    pub is_utf16_expanded: bool,
    pub unsupported_compression: bool,
}

fn lv_overflow_err(lid: u64, context: &str, warnings: &mut Vec<DiagnosticWarning>) -> ForensicError {
    let message = format!("LongValue ID {lid} {context} exceeds safety cap {MAX_LONG_VALUE_BYTES} bytes");
    warnings.push(DiagnosticWarning {
        severity: WarningSeverity::Warn,
        tool_id: "srum.db".to_string(),
        source: format!("ESE LV {lid}"),
        message: message.clone(),
    });
    ForensicError::parse("ESE-LV", message)
}

fn checked_lv_append(
    out: &mut Vec<u8>,
    slice: &[u8],
    lid: u64,
    warnings: &mut Vec<DiagnosticWarning>,
) -> Result<(), ForensicError> {
    out.len()
        .checked_add(slice.len())
        .filter(|&n| n <= MAX_LONG_VALUE_BYTES)
        .ok_or_else(|| lv_overflow_err(lid, "cumulative reassembled size", warnings))?;
    out.extend_from_slice(slice);
    Ok(())
}

#[derive(Debug, Clone)]
pub struct LongValueIndex {
    chunks_4: BTreeMap<u32, Vec<(u32, Vec<u8>)>>,
    chunks_8: BTreeMap<u64, Vec<(u32, Vec<u8>)>>,
    sizes_4: BTreeMap<u32, u32>,
    sizes_8: BTreeMap<u64, u32>,
    cache: Arc<Mutex<LvCache>>,
    table_budget: Option<Arc<AtomicUsize>>,
}

impl LongValueIndex {
    pub fn empty() -> Self {
        Self {
            chunks_4: BTreeMap::new(),
            chunks_8: BTreeMap::new(),
            sizes_4: BTreeMap::new(),
            sizes_8: BTreeMap::new(),
            cache: Arc::new(Mutex::new(LvCache::default())),
            table_budget: None,
        }
    }

    /// Attaches a shared cumulative materialized-byte budget enforced across repeated
    /// `LongValue` resolutions during a single table read.
    pub fn with_table_budget(mut self, budget: Arc<AtomicUsize>) -> Self {
        self.table_budget = Some(budget);
        self
    }

    #[cfg(test)]
    pub(crate) fn from_test_chunks_4(lid: u32, ul_size: Option<u32>, mut chunks: Vec<(u32, Vec<u8>)>) -> Self {
        chunks.sort_by_key(|(offset, _)| *offset);
        let mut idx = Self::empty();
        idx.chunks_4.insert(lid, chunks);
        if let Some(sz) = ul_size {
            idx.sizes_4.insert(lid, sz);
        }
        idx
    }

    pub fn build(
        data: &[u8],
        header: &EseHeader,
        lv_pgno_fdp: u32,
        warnings: &mut Vec<DiagnosticWarning>,
    ) -> Result<Self, ForensicError> {
        let entries = match walk_btree(data, header, lv_pgno_fdp, WalkOptions::forensic_default(), warnings) {
            Ok(e) => e,
            Err(err) => {
                warnings.push(DiagnosticWarning {
                    severity: WarningSeverity::Warn,
                    tool_id: "srum.db".to_string(),
                    source: format!("ESE LV tree {lv_pgno_fdp}"),
                    message: format!("failed to read LongValue tree: {err}"),
                });
                return Ok(Self::empty());
            }
        };

        let mut chunks_4: BTreeMap<u32, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
        let mut chunks_8: BTreeMap<u64, Vec<(u32, Vec<u8>)>> = BTreeMap::new();
        let mut sizes_4: BTreeMap<u32, u32> = BTreeMap::new();
        let mut sizes_8: BTreeMap<u64, u32> = BTreeMap::new();
        let mut pending_8: Vec<([u8; 8], Vec<u8>)> = Vec::new();
        for entry in entries {
            if entry.tag_flags.is_versioned() && entry.data == [0x00] {
                continue;
            }
            match entry.key.len() {
                4 => {
                    if entry.data.len() >= 8 {
                        let lid = u32::from_be_bytes([entry.key[0], entry.key[1], entry.key[2], entry.key[3]]);
                        let ul_size = u32::from_le_bytes([entry.data[4], entry.data[5], entry.data[6], entry.data[7]]);
                        sizes_4.insert(lid, ul_size);
                    }
                }
                8 => {
                    if let Ok(key8) = <[u8; 8]>::try_from(entry.key.as_slice()) {
                        pending_8.push((key8, entry.data));
                    }
                }
                12 => {
                    let lid = u64::from_be_bytes(entry.key[0..8].try_into().unwrap_or([0; 8]));
                    let offset = u32::from_be_bytes([entry.key[8], entry.key[9], entry.key[10], entry.key[11]]);
                    chunks_8.entry(lid).or_default().push((offset, entry.data));
                }
                _ => {}
            }
        }

        for (key8, entry_data) in pending_8 {
            let lid8 = u64::from_be_bytes(key8);
            let lid4 = u32::from_be_bytes([key8[0], key8[1], key8[2], key8[3]]);
            let offset = u32::from_be_bytes([key8[4], key8[5], key8[6], key8[7]]);
            let is_lid8_root = entry_data.len() == 8 && (chunks_8.contains_key(&lid8) || !sizes_4.contains_key(&lid4));
            if is_lid8_root {
                let ul_size = u32::from_le_bytes([entry_data[4], entry_data[5], entry_data[6], entry_data[7]]);
                sizes_8.insert(lid8, ul_size);
            } else {
                chunks_4.entry(lid4).or_default().push((offset, entry_data));
            }
        }

        for chunks in chunks_4.values_mut() {
            chunks.sort_by_key(|(offset, _)| *offset);
        }
        for chunks in chunks_8.values_mut() {
            chunks.sort_by_key(|(offset, _)| *offset);
        }

        Ok(Self {
            chunks_4,
            chunks_8,
            sizes_4,
            sizes_8,
            cache: Arc::new(Mutex::new(LvCache::default())),
            table_budget: None,
        })
    }

    pub fn resolve(
        &self,
        lid_bytes: &[u8],
        compressed: bool,
        warnings: &mut Vec<DiagnosticWarning>,
    ) -> Result<Option<ResolvedLongValue>, ForensicError> {
        self.resolve_column(lid_bytes, compressed, false, warnings)
    }

    pub fn resolve_column(
        &self,
        lid_bytes: &[u8],
        tagged_compressed: bool,
        col_compressed: bool,
        warnings: &mut Vec<DiagnosticWarning>,
    ) -> Result<Option<ResolvedLongValue>, ForensicError> {
        let (lid, ul_size, chunks) = match lid_bytes.len() {
            4 => {
                let lid32 = u32::from_le_bytes([lid_bytes[0], lid_bytes[1], lid_bytes[2], lid_bytes[3]]);
                (
                    u64::from(lid32),
                    self.sizes_4.get(&lid32).copied(),
                    self.chunks_4.get(&lid32),
                )
            }
            8 => {
                let lid64 = u64::from_le_bytes(lid_bytes.try_into().unwrap_or([0; 8]));
                (lid64, self.sizes_8.get(&lid64).copied(), self.chunks_8.get(&lid64))
            }
            _ => {
                warnings.push(DiagnosticWarning {
                    severity: WarningSeverity::Warn,
                    tool_id: "srum.db".to_string(),
                    source: "ESE LV".to_string(),
                    message: format!("unexpected LongValue ID length {} bytes", lid_bytes.len()),
                });
                return Ok(None);
            }
        };

        let Some(chunks) = chunks else {
            warnings.push(DiagnosticWarning {
                severity: WarningSeverity::Warn,
                tool_id: "srum.db".to_string(),
                source: "ESE LV".to_string(),
                message: format!("missing LongValue ID {lid}"),
            });
            return Ok(None);
        };

        let cache_key = (lid, tagged_compressed, col_compressed);
        if let Ok(guard) = self.cache.lock()
            && let Some(cached) = guard.entries.get(&cache_key)
        {
            charge_table_budget(self.table_budget.as_deref(), cached.bytes.len(), lid, warnings)?;
            return Ok(Some(cached.clone()));
        }

        let resolved = self.resolve_uncached(lid, ul_size, chunks, tagged_compressed, col_compressed, warnings)?;
        charge_table_budget(self.table_budget.as_deref(), resolved.bytes.len(), lid, warnings)?;
        if let Ok(mut guard) = self.cache.lock()
            && let Some(next_used) = guard.bytes_used.checked_add(resolved.bytes.len())
            && next_used <= MAX_LONG_VALUE_CACHE_BYTES
        {
            guard.bytes_used = next_used;
            guard.entries.insert(cache_key, resolved.clone());
        }
        Ok(Some(resolved))
    }

    fn resolve_uncached(
        &self,
        lid: u64,
        ul_size: Option<u32>,
        chunks: &[(u32, Vec<u8>)],
        tagged_compressed: bool,
        col_compressed: bool,
        warnings: &mut Vec<DiagnosticWarning>,
    ) -> Result<ResolvedLongValue, ForensicError> {
        let should_decompress = tagged_compressed || col_compressed;
        if !should_decompress {
            let mut total_len: usize = 0;
            for (_, chunk) in chunks {
                total_len = total_len
                    .checked_add(chunk.len())
                    .filter(|&n| n <= MAX_LONG_VALUE_BYTES)
                    .ok_or_else(|| lv_overflow_err(lid, "uncompressed size", warnings))?;
            }
            let mut combined = Vec::with_capacity(total_len);
            for (_, chunk) in chunks {
                combined.extend_from_slice(chunk);
            }
            return Ok(ResolvedLongValue {
                bytes: combined,
                is_utf16_expanded: false,
                unsupported_compression: false,
            });
        }

        // If `tagged_compressed` is explicitly set across multiple chunks where a single
        // compressed stream was split across chunks (rather than compressed per-chunk),
        // fall back to whole-stream decompression when continuation chunks lack headers.
        if tagged_compressed
            && chunks.len() > 1
            && !chunks
                .iter()
                .filter(|(_, c)| !c.is_empty())
                .all(|(_, c)| is_known_ese_compression_header(c[0]))
        {
            let mut total_len: usize = 0;
            for (_, chunk) in chunks {
                total_len = total_len
                    .checked_add(chunk.len())
                    .filter(|&n| n <= MAX_LONG_VALUE_BYTES)
                    .ok_or_else(|| lv_overflow_err(lid, "whole-stream compressed size", warnings))?;
            }
            let mut combined = Vec::with_capacity(total_len);
            for (_, chunk) in chunks {
                combined.extend_from_slice(chunk);
            }
            if combined.is_empty() {
                return Ok(ResolvedLongValue {
                    bytes: combined,
                    is_utf16_expanded: false,
                    unsupported_compression: false,
                });
            }
            return match decompress_ese_value(&combined, warnings) {
                Ok(DecompressOutcome::Decompressed {
                    bytes,
                    is_utf16_expanded,
                }) => Ok(ResolvedLongValue {
                    bytes,
                    is_utf16_expanded,
                    unsupported_compression: false,
                }),
                Ok(DecompressOutcome::Unsupported { .. }) => Ok(ResolvedLongValue {
                    bytes: combined,
                    is_utf16_expanded: false,
                    unsupported_compression: true,
                }),
                Err(err) => {
                    warnings.push(DiagnosticWarning {
                        severity: WarningSeverity::Warn,
                        tool_id: "srum.db".to_string(),
                        source: format!("ESE LV {lid}"),
                        message: format!("LongValue decompression failed ({err}); preserving raw binary"),
                    });
                    Ok(ResolvedLongValue {
                        bytes: combined,
                        is_utf16_expanded: false,
                        unsupported_compression: true,
                    })
                }
            };
        }

        let mut out = Vec::new();
        let mut any_utf16_expanded = false;
        let mut any_unsupported_or_error = false;
        for (idx, (offset, chunk)) in chunks.iter().enumerate() {
            if chunk.is_empty() {
                continue;
            }
            let expected_span: Option<u32> = if idx + 1 < chunks.len() {
                chunks[idx + 1].0.checked_sub(*offset)
            } else {
                ul_size.and_then(|s| s.checked_sub(*offset))
            };
            let is_exact_uncompressed_span =
                !tagged_compressed && expected_span.is_some_and(|span| usize::try_from(span).ok() == Some(chunk.len()));
            let attempt =
                tagged_compressed || (!is_exact_uncompressed_span && is_known_ese_compression_header(chunk[0]));
            if !attempt {
                checked_lv_append(&mut out, chunk, lid, warnings)?;
                continue;
            }
            match decompress_ese_value(chunk, warnings) {
                Ok(DecompressOutcome::Decompressed {
                    bytes,
                    is_utf16_expanded,
                }) => {
                    any_utf16_expanded |= is_utf16_expanded;
                    checked_lv_append(&mut out, &bytes, lid, warnings)?;
                }
                Ok(DecompressOutcome::Unsupported { .. }) => {
                    if tagged_compressed {
                        any_unsupported_or_error = true;
                    }
                    checked_lv_append(&mut out, chunk, lid, warnings)?;
                }
                Err(err) => {
                    warnings.push(DiagnosticWarning {
                        severity: WarningSeverity::Warn,
                        tool_id: "srum.db".to_string(),
                        source: format!("ESE LV {lid}"),
                        message: format!("LongValue chunk decompression failed ({err}); preserving raw binary"),
                    });
                    any_unsupported_or_error = true;
                    checked_lv_append(&mut out, chunk, lid, warnings)?;
                }
            }
        }

        Ok(ResolvedLongValue {
            bytes: out,
            is_utf16_expanded: any_utf16_expanded,
            unsupported_compression: any_unsupported_or_error,
        })
    }
}

#[cfg(test)]
mod security_tests {
    use super::*;

    #[test]
    fn long_value_table_budget_blocks_row_aliasing_amplification() {
        let payload = vec![0x41u8; 4096];
        let budget = Arc::new(AtomicUsize::new(0));
        // Pre-seed near the cap so two resolutions of 4 KiB exceed MAX_TABLE_MATERIALIZED_BYTES.
        budget.store(MAX_TABLE_MATERIALIZED_BYTES - 5000, Ordering::Relaxed);
        let idx = LongValueIndex::from_test_chunks_4(1, Some(4096), vec![(0, payload)]).with_table_budget(budget);
        let mut warnings = Vec::new();
        let first = idx.resolve_column(&1u32.to_le_bytes(), false, false, &mut warnings);
        assert!(first.is_ok());
        assert_eq!(first.unwrap().unwrap().bytes.len(), 4096);
        let second = idx.resolve_column(&1u32.to_le_bytes(), false, false, &mut warnings);
        assert!(second.is_err(), "expected table LongValue budget error on aliased row");
    }
}
