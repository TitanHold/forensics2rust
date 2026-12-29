use std::io::Read;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::ForensicError;

/// Default maximum single-artifact file size loaded into memory (512 MiB).
pub const DEFAULT_MAX_ARTIFACT_BYTES: u64 = 512 * 1024 * 1024;

fn is_windows_reparse_point(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Reads a regular, non-symlink, non-reparse-point file up to `max_bytes` into memory.
///
/// Guards against symlink traversal, Windows reparse points/junctions, non-regular files
/// (FIFOs, sockets, devices), TOCTOU file replacement between metadata check and open, and
/// unbounded growth during read via `Read::take(max_bytes + 1)`.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, ForensicError> {
    let label = path.display().to_string();
    let meta = std::fs::symlink_metadata(path).map_err(|err| ForensicError::io_classified(&label, err))?;
    if meta.file_type().is_symlink() || is_windows_reparse_point(&meta) || !meta.file_type().is_file() {
        return Err(ForensicError::InvalidArgument(format!(
            "refusing symlink, reparse point, or non-regular file: {label}"
        )));
    }
    if meta.len() > max_bytes {
        return Err(ForensicError::parse(
            &label,
            format!("file size {} exceeds safety cap {max_bytes} bytes", meta.len()),
        ));
    }

    let file = std::fs::File::open(path).map_err(|err| ForensicError::io_classified(&label, err))?;
    let opened_meta = file
        .metadata()
        .map_err(|err| ForensicError::io_classified(&label, err))?;
    if opened_meta.file_type().is_symlink()
        || is_windows_reparse_point(&opened_meta)
        || !opened_meta.file_type().is_file()
    {
        return Err(ForensicError::InvalidArgument(format!(
            "refusing symlink, reparse point, or non-regular file: {label}"
        )));
    }
    if opened_meta.len() > max_bytes {
        return Err(ForensicError::parse(
            &label,
            format!("file size {} exceeds safety cap {max_bytes} bytes", opened_meta.len()),
        ));
    }

    let capacity = usize::try_from(opened_meta.len()).unwrap_or(0).min(16 * 1024 * 1024);
    let mut buf = Vec::with_capacity(capacity);
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .map_err(|err| ForensicError::io_classified(&label, err))?;
    if (buf.len() as u64) > max_bytes {
        return Err(ForensicError::parse(
            &label,
            format!("file grew beyond safety cap {max_bytes} bytes while reading"),
        ));
    }
    Ok(buf)
}

/// Source of forensic data for a DFIR provider: either live OS/API inspection
/// or deterministic offline analysis of an artifact path or raw byte buffer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum ForensicSource {
    #[default]
    Live,
    OfflinePath(PathBuf),
    OfflineBytes(Vec<u8>),
}

impl ForensicSource {
    /// Builds a `ForensicSource::OfflinePath` when `Some(path)` is supplied,
    /// or `ForensicSource::Live` when `None`.
    pub fn from_optional_path(path: Option<PathBuf>) -> Self {
        match path {
            Some(p) => Self::OfflinePath(p),
            None => Self::Live,
        }
    }

    /// Returns `true` when configured for live Windows OS collection.
    pub fn is_live(&self) -> bool {
        matches!(self, Self::Live)
    }

    /// Returns `true` when backed by an offline file path or raw byte buffer.
    pub fn is_offline(&self) -> bool {
        !self.is_live()
    }

    /// Returns the filesystem path if this source is `OfflinePath`.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::OfflinePath(p) => Some(p.as_path()),
            Self::Live | Self::OfflineBytes(_) => None,
        }
    }

    /// Human-readable diagnostic label describing the source.
    pub fn label(&self) -> String {
        match self {
            Self::Live => "live".to_string(),
            Self::OfflinePath(p) => p.display().to_string(),
            Self::OfflineBytes(bytes) => format!("<memory:{} bytes>", bytes.len()),
        }
    }

    /// Reads raw bytes from an offline path or in-memory buffer.
    ///
    /// Returns `ForensicError::InvalidArgument` for `Live` sources and
    /// classifies filesystem errors into `NotFound`, `PermissionDenied`, or `Io`.
    pub fn read_bytes(&self) -> Result<Vec<u8>, ForensicError> {
        match self {
            Self::Live => Err(ForensicError::InvalidArgument(
                "cannot read raw bytes from Live source; supply an offline artifact path or buffer".to_string(),
            )),
            Self::OfflinePath(path) => read_regular_file_bounded(path, DEFAULT_MAX_ARTIFACT_BYTES),
            Self::OfflineBytes(bytes) => Ok(bytes.clone()),
        }
    }
}
