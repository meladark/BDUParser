use bdu_parser::cyclonedx::{BomFormat, SpecVersion, parse_modern};
use serde_json::json;

#[test]
fn parses_modern_json_versions_and_nested_components() {
    for version in [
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
            "metadata": {
                "component": {
                    "type": "application",
                    "name": "service",
                    "version": "1.0.0"
                }
            },
            "components": [{
                "type": "library",
                "bom-ref": "pkg-a",
                "name": "pkg-a",
                "components": [{
                    "type": "library",
                    "bom-ref": "pkg-b",
                    "name": "pkg-b"
                }]
            }]
        });

        let parsed = parse_modern(input.to_string().as_bytes(), BomFormat::Json, version).unwrap();

        assert_eq!(parsed.spec_version, version);
        assert_eq!(
            parsed
                .components
                .iter()
                .map(|component| component.name.as_str())
                .collect::<Vec<_>>(),
            vec!["service", "pkg-a", "pkg-b"]
        );
        assert_eq!(parsed.components[2].version, None);
    }
}

#[test]
fn parses_modern_xml_components() {
    let input = br#"<?xml version="1.0" encoding="UTF-8"?>
        <bom xmlns="http://cyclonedx.org/schema/bom/1.7" version="1">
          <metadata><component type="application"><name>service</name></component></metadata>
          <components><component type="library" bom-ref="pkg-a"><name>pkg-a</name><version>1.2.3</version></component></components>
        </bom>"#;

    let parsed = parse_modern(input, BomFormat::Xml, SpecVersion::V1_7).unwrap();

    assert_eq!(parsed.components.len(), 2);
    assert_eq!(parsed.components[0].name, "service");
    assert_eq!(parsed.components[1].purl, None);
}

#[test]
fn rejects_modern_component_without_name() {
    let input = br#"{
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "version": 1,
        "components": [{"type": "library"}]
    }"#;

    let error = parse_modern(input, BomFormat::Json, SpecVersion::V1_7).unwrap_err();
    assert!(error.to_string().contains("name"));
}
