#![forbid(unsafe_code)]

use forensics2rust_hive::regf::{REG_BINARY, REG_DWORD, REG_QWORD, REG_SZ, RegValueData, RegfBuilder, RegfHive};
use proptest::prelude::*;

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn arbitrary_bytes_never_panic_regf(bytes in prop::collection::vec(any::<u8>(), 0..=8192)) {
        let _ = RegfHive::from_bytes(&bytes);
        let _ = RegfHive::from_bytes_tolerant(&bytes);
    }

    #[test]
    fn regf_magic_prefix_never_panic(
        hdr_rest in prop::collection::vec(any::<u8>(), 0..=4092),
        hbin_rest in prop::collection::vec(any::<u8>(), 0..=4092),
    ) {
        let mut buf = Vec::with_capacity(8192);
        buf.extend_from_slice(b"regf");
        buf.extend_from_slice(&hdr_rest);
        buf.resize(4096, 0);
        buf.extend_from_slice(b"hbin");
        buf.extend_from_slice(&hbin_rest);
        let _ = RegfHive::from_bytes(&buf);
        let _ = RegfHive::from_bytes_tolerant(&buf);
    }

    #[test]
    fn reg_value_data_from_raw_never_panic(
        raw_type in any::<u32>(),
        raw_bytes in prop::collection::vec(any::<u8>(), 0..=512),
    ) {
        let _ = RegValueData::from_raw(raw_type, &raw_bytes);
    }

    #[test]
    fn regf_builder_roundtrip_preserves_values(
        subkey_name in "[A-Za-z0-9_]{1,24}",
        str_val in "[A-Za-z0-9 _.-]{0,48}",
        dword_val in any::<u32>(),
        qword_val in any::<u64>(),
        bin_val in prop::collection::vec(any::<u8>(), 0..=64),
    ) {
        let mut builder = RegfBuilder::new("ROOT");
        let path = format!("\\{subkey_name}");
        builder
            .add_sz(&path, "StrVal", &str_val)
            .add_dword(&path, "DwordVal", dword_val)
            .add_qword(&path, "QwordVal", qword_val)
            .add_raw_value(&path, "BinVal", REG_BINARY, bin_val.clone());

        let bytes = builder.build();
        let hive = RegfHive::from_bytes(&bytes).expect("RegfBuilder output must parse cleanly");
        let key = hive.find_key(&subkey_name).expect("created subkey must exist");

        let sz_entry = key.value("StrVal").expect("StrVal must exist");
        prop_assert_eq!(sz_entry.data.raw_type(), REG_SZ);
        prop_assert_eq!(sz_entry.data.as_str(), Some(str_val.as_str()));

        let dw_entry = key.value("DwordVal").expect("DwordVal must exist");
        prop_assert_eq!(dw_entry.data.raw_type(), REG_DWORD);
        prop_assert_eq!(dw_entry.data.as_u32(), Some(dword_val));

        let qw_entry = key.value("QwordVal").expect("QwordVal must exist");
        prop_assert_eq!(qw_entry.data.raw_type(), REG_QWORD);
        prop_assert_eq!(qw_entry.data.as_u64(), Some(qword_val));

        let bin_entry = key.value("BinVal").expect("BinVal must exist");
        prop_assert_eq!(bin_entry.data.raw_type(), REG_BINARY);
        prop_assert_eq!(bin_entry.data.as_bytes(), Some(bin_val.as_slice()));
    }
}
