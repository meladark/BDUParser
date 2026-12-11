use std::str::FromStr;

use bdu_parser::cyclonedx::{BomFormat, SpecVersion};

#[test]
fn parses_supported_formats_case_insensitively() {
    assert_eq!(BomFormat::from_str("json").unwrap(), BomFormat::Json);
    assert_eq!(BomFormat::from_str("XML").unwrap(), BomFormat::Xml);
}

#[test]
fn parses_and_displays_all_supported_spec_versions() {
    for (text, expected) in [
        ("1.0", SpecVersion::V1_0),
        ("1.1", SpecVersion::V1_1),
        ("1.2", SpecVersion::V1_2),
        ("1.3", SpecVersion::V1_3),
        ("1.4", SpecVersion::V1_4),
        ("1.5", SpecVersion::V1_5),
        ("1.6", SpecVersion::V1_6),
        ("1.7", SpecVersion::V1_7),
    ] {
        assert_eq!(SpecVersion::from_str(text).unwrap(), expected);
        assert_eq!(expected.to_string(), text);
    }
}

#[test]
fn rejects_unknown_format_and_version() {
    assert!(BomFormat::from_str("yaml").is_err());
    assert!(SpecVersion::from_str("2.0").is_err());
}
