# Changelog

All notable changes to `forensics2rust` are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and releases follow **GUAP Policy G10** (`YYYY.MM.DD-<h4>` Git tags; Cargo SemVer `YYYY.M.D+<h4>`).

## [Unreleased]

### Removed
- **Legacy Win32 Desktop UI Retirement**: Removed the standalone Win32 desktop console crate and `guap-kit` Win32 UI dependency, consolidating the desktop UI onto cross-platform `forensics2rust-iced` (`iced 0.14` with `tiny-skia` software rendering, `#![forbid(unsafe_code)]`). Live non-GUI Win32 OS/ETW/WMI/COM probes (`forensics2rust-hive/src/etw.rs`, `evtx`, `srum`, `artifacts`, `posture`) remain intact.

### Added & Changed
- **Wave 4 Public Polish & Security Hardening**:
  - Updated `zbus` `5.19.0 -> 5.19.2` to resolve `RUSTSEC-2026-0724` in `cargo-deny`.
  - Removed unreachable `cargo` Dependabot block in `.github/dependabot.yml` (sibling path crates `../guap-kit/crates/*` cannot be resolved by Dependabot; `cargo-deny` runs weekly in `ci.yml`).
  - Added shared `read_regular_file_bounded` helper in `forensics2rust-core` (rejecting symlinks, Windows reparse points, non-regular files, TOCTOU swaps, and oversized artifacts) and replaced remaining unbounded `fs::read` / `read_to_end` calls across domain crates.
  - Pinned `PolicyMode::ReadOnlyOnly` unconditionally inside `forensics2rust_mcp::build_registry` and enforced `guap_mcp::MAX_JSONRPC_LINE_BYTES` framing bounds in `serve_reader_writer`.
  - Hardened `forensics2rust-report` and `hive export --reg-out` file writers with ancestor/reparse checks and atomic sibling temp-file replacement (`0o600` on Unix); set `0o600` on `TempDbFile` on Unix.
  - Removed stale `wgpu` documentation claims (`forensics2rust-iced` uses `tiny-skia`), removed unused macOS branch in `vss.rs`, synced `SECURITY.md` release tag (`2026.12.20-4e17`) and SHA-256 object-format wording, and added `.github/ISSUE_TEMPLATE/`.
- **Wave 2 Security Remediation (`efb54ec`)**: Hardened offline PE module path loading, EVTX cumulative XML/record/file caps, ESE `LongValue` row-aliasing budgets, MCP offline-root confinement, atomic `restore_previous_file`, `release.yml` gates, and synced `.guap-kit-rev` to `d3012886f246`.
- **MSRV Alignment (`1.92`)**: Aligned declared `rust-version` and current docs from `1.89` to `1.92` to match resolved `rfd 0.18.0` (`rust-version = "1.92"`).
- **MCP Schema Validation Parity & `guap-kit` Sync**: Updated `forensics2rust-mcp` schemas for `guap-mcp` pre-execution JSON Schema validation (`-32003` policy precedence ahead of `-32602` invalid-params) — allowing dynamic `srum.db` table columns, union `query` (`["string", "object"]`) and `sort` (`["string", "array"]`) schemas, and `capabilities.experimental.guapRollback = true` (which fails closed with `-32003` under permanent `PolicyMode::ReadOnlyOnly` posture).
- **Crash Test Stabilization (`d6bfd3f`)**: Sequentialized 8 GiB sparse minidump peek tests in `forensics2rust-crash` to avoid concurrent 24 GiB NTFS temporary file spikes during parallel workspace test runs.
- **Automated Security Scanning & Policy G10 Releases**: Added `.github/workflows/codeql.yml` (CodeQL static analysis for Rust and GitHub Actions), enforced `cargo-deny` (`advisories bans licenses sources`), and aligned `.github/workflows/release.yml` to Policy G10 (`YYYY.MM.DD-<h4>`) tags with protected `release-approval` environments.
- **Standalone MCP Binary & Historical MSRV `1.89` (subsequently raised to `1.92`)**: Added standalone `forensics2rust-mcp` binary (`4` shipped binaries total) and initially standardized workspace MSRV to Rust `1.89` (`edition = "2024"`, later raised to `1.92` for `rfd 0.18.0`).

## [0.1.0] - 2026-11-23

### Added
- **Pure-Rust DFIR Workspace (Edition 2024, initial MSRV `1.89` -> `1.92`)**: `forensics2rust-core`, `forensics2rust-evtx`, `forensics2rust-hive`, `forensics2rust-srum`, `forensics2rust-crash`, `forensics2rust-artifacts`, `forensics2rust-posture`, `forensics2rust-report`, `forensics2rust-mcp`, `forensics2rust-cli`, and `forensics2rust-iced` (plus legacy Win32 console retired in Unreleased).
- **`forensics2rust-core` (`#![forbid(unsafe_code)]`)**: `ForensicSource` (`Live`/`OfflinePath`/`OfflineBytes`), `ForensicError` with graceful `guap_table::TableError` mapping and elevation/missing-artifact classification, 45-tool `FORENSIC_TOOL_CATALOG`, pure-Rust Windows DFIR primitive decoders (FILETIME, OLE Automation DATE, SID, mixed-endian GUID, UTF-16LE, IEEE 802.3 CRC-32, hex, ROT13), `QueryHelper` over `guap-table`, and `tracing_subscriber` logging.
- **Governance & Packaging**: Apache-2.0 `LICENSE`, `NOTICE`, `deny.toml`, `rustfmt.toml`, `.cargo/config.toml`, `mcp.json`, `smithery.yaml`, `metadata.json`, and `packaging/` manifests for WinGet and Homebrew.
