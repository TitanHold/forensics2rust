#![forbid(unsafe_code)]

use forensics2rust_core::DiagnosticWarning;
use forensics2rust_srum::ese::EseDatabase;
use forensics2rust_srum::ese::compress::decompress_ese_value;
use forensics2rust_srum::ese::header::{ESE_SIGNATURE, PageFormat, parse_database_header};
use forensics2rust_srum::ese::page::parse_page;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_bytes_never_panic_ese_db(bytes in prop::collection::vec(any::<u8>(), 0..=8192)) {
        let _ = EseDatabase::from_bytes(&bytes);
        let _ = parse_database_header(&bytes);
    }

    #[test]
    fn ese_magic_header_and_page_never_panic(
        tail in prop::collection::vec(any::<u8>(), 0..=8192),
        pgno in 0u32..4,
    ) {
        let mut buf = vec![0u8; 8192 + tail.len()];
        buf[4..8].copy_from_slice(&ESE_SIGNATURE.to_le_bytes());
        buf[236..240].copy_from_slice(&4096u32.to_le_bytes());
        let copy_len = tail.len().min(buf.len().saturating_sub(240));
        buf[240..240 + copy_len].copy_from_slice(&tail[..copy_len]);

        let _ = parse_database_header(&buf);
        let _ = EseDatabase::from_bytes(&buf);

        let mut warnings: Vec<DiagnosticWarning> = Vec::new();
        let _ = parse_page(&buf, 4096, PageFormat::Small, pgno, &mut warnings);
    }

    #[test]
    fn ese_decompress_never_panic(bytes in prop::collection::vec(any::<u8>(), 0..=1024)) {
        let mut warnings = Vec::new();
        let _ = decompress_ese_value(&bytes, &mut warnings);
    }
}
