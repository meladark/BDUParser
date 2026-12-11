use bdu_parser::cyclonedx::{BomFormat, SpecVersion, convert_bytes, parse_bytes};
use serde_json::json;

#[test]
fn autodetects_and_parses_json_versions_1_0_through_1_7() {
    for version in [
        SpecVersion::V1_0,
        SpecVersion::V1_1,
        SpecVersion::V1_2,
        SpecVersion::V1_3,
        SpecVersion::V1_4,
        SpecVersion::V1_5,
        SpecVersion::V1_6,
        SpecVersion::V1_7,
    ] {
        let input = json!({
            "bomFormat": "CycloneDX",
            "specVersion": version.to_string(),
            "version": 1,
            "components": [{"type": "library", "name": "openssl"}]
        });
        let parsed = parse_bytes(input.to_string().as_bytes(), None).unwrap();
        assert_eq!(parsed.format, BomFormat::Json);
        assert_eq!(parsed.spec_version, version);
        assert_eq!(parsed.components[0].name, "openssl");
    }
}

#[test]
fn autodetects_and_parses_xml_versions_1_0_through_1_7() {
    for version in [
        SpecVersion::V1_0,
        SpecVersion::V1_1,
        SpecVersion::V1_2,
        SpecVersion::V1_3,
        SpecVersion::V1_4,
        SpecVersion::V1_5,
        SpecVersion::V1_6,
        SpecVersion::V1_7,
    ] {
        let input = format!(
            r#"<bom xmlns="http://cyclonedx.org/schema/bom/{version}" version="1"><components><component type="library"><name>openssl</name></component></components></bom>"#,
            version = version
        );
        let parsed = parse_bytes(input.as_bytes(), None).unwrap();
        assert_eq!(parsed.format, BomFormat::Xml);
        assert_eq!(parsed.spec_version, version);
        assert_eq!(parsed.components[0].name, "openssl");
    }
}

#[test]
fn converts_between_json_and_xml_and_reports_optional_data_loss() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.0",
        "version": 1,
        "metadata": {"timestamp": "2026-01-01T00:00:00Z"},
        "components": [{"type": "library", "name": "openssl", "description": "optional"}]
    }"#;

    let result = convert_bytes(input, None, BomFormat::Xml, Some(SpecVersion::V1_7)).unwrap();

    let output = String::from_utf8(result.output).unwrap();
    assert!(output.contains("schema/bom/1.7"));
    assert!(output.contains("<name>openssl</name>"));
    assert!(!result.warnings.is_empty());
}

#[test]
fn reports_optional_xml_fields_that_are_not_needed_for_search() {
    let input = br#"<bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
        <components><component type="library"><name>openssl</name><description>optional</description></component></components>
    </bom>"#;

    let result = convert_bytes(input, None, BomFormat::Json, None).unwrap();

    assert!(!result.warnings.is_empty());
}

#[test]
fn omits_bom_ref_when_converting_to_versions_before_1_5() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"type": "library", "bom-ref": "pkg-a", "name": "openssl"}]
    }"#;

    let result = convert_bytes(input, None, BomFormat::Json, Some(SpecVersion::V1_4)).unwrap();
    let output = String::from_utf8(result.output).unwrap();

    assert!(!output.contains("bom-ref"));
}

#[test]
fn rejects_component_without_name() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"type": "library"}]
    }"#;

    let error = parse_bytes(input, Some(BomFormat::Json)).unwrap_err();
    assert!(error.to_string().contains("components[].name"));
}

#[test]
fn rejects_malformed_json_before_component_extraction() {
    let error = parse_bytes(br#"{"bomFormat":"CycloneDX","specVersion":"1.7""#, None).unwrap_err();

    assert!(error.to_string().contains("JSON"));
}

#[test]
fn rejects_unknown_json_specification_version() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "2.0",
        "version": 1,
        "components": [{"name": "openssl"}]
    }"#;

    let error = parse_bytes(input, None).unwrap_err();

    assert!(
        error
            .to_string()
            .contains("unsupported CycloneDX specification version")
    );
}

#[test]
fn rejects_xml_without_a_cyclonedx_namespace() {
    let error = parse_bytes(
        br#"<bom version="1"><components><component><name>openssl</name></component></components></bom>"#,
        None,
    )
    .unwrap_err();

    assert!(error.to_string().contains("namespace"));
}

#[test]
fn escapes_component_values_when_serializing_xml() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"name": "lib&core", "version": "1<2", "purl": "pkg:generic/lib?x=\"1\""}]
    }"#;

    let result = convert_bytes(input, None, BomFormat::Xml, None).unwrap();
    let output = String::from_utf8(result.output).unwrap();

    assert!(output.contains("<name>lib&amp;core</name>"));
    assert!(output.contains("<version>1&lt;2</version>"));
    assert!(output.contains("&quot;1&quot;"));
}
