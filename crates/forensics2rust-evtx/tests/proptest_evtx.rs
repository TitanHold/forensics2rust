#![forbid(unsafe_code)]

use forensics2rust_evtx::EvtxArchive;
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_bytes_never_panic_evtx(bytes in prop::collection::vec(any::<u8>(), 0..=4096)) {
        let _ = EvtxArchive::from_bytes(&bytes);
    }

    #[test]
    fn elf_header_and_chunk_prefix_never_panic_evtx(
        hdr_tail in prop::collection::vec(any::<u8>(), 0..=4088),
        chunk_tail in prop::collection::vec(any::<u8>(), 0..=2048),
    ) {
        let mut buf = Vec::with_capacity(4096 + 65_536);
        buf.extend_from_slice(b"ElfFile\0");
        buf.extend_from_slice(&hdr_tail);
        if buf.len() < 4096 {
            buf.resize(4096, 0);
        } else {
            buf.truncate(4096);
        }
        buf.extend_from_slice(b"ElfChnk\0");
        buf.extend_from_slice(&chunk_tail);
        let _ = EvtxArchive::from_bytes(&buf);
    }
}
