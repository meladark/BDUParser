mod error;
pub(crate) mod json;
mod legacy;
mod model;
pub mod modern;
pub(crate) mod xml;

pub use error::{ConversionError, ConversionWarning};
pub use model::{BomComponent, BomFormat, ConversionResult, ParsedBom, SpecVersion};
pub use modern::parse_modern;

use std::{fs, path::Path};

use serde_json::{Map, Value, json};

pub fn parse_bytes(input: &[u8], format: Option<BomFormat>) -> Result<ParsedBom, ConversionError> {
    let format = format.unwrap_or_else(|| detect_format(input));
    let version = match format {
        BomFormat::Json => {
            let document: Value = serde_json::from_slice(input)?;
            json::detect_spec_version(&document)?
        }
        BomFormat::Xml => xml::detect_spec_version(input)?,
    };

    match (format, version) {
        (
            format @ (BomFormat::Json | BomFormat::Xml),
            version @ (SpecVersion::V1_3
            | SpecVersion::V1_4
            | SpecVersion::V1_5
            | SpecVersion::V1_6
            | SpecVersion::V1_7),
        ) => match parse_modern(input, format, version) {
            Ok(parsed) => Ok(parsed),
            Err(error)
                if format == BomFormat::Json
                    || (format == BomFormat::Xml && is_modern_xml_compatibility_error(&error)) =>
            {
                legacy::parse_legacy(input, format, version)
            }
            Err(error) => Err(error),
        },
        (BomFormat::Xml, version) => legacy::parse_legacy(input, BomFormat::Xml, version),
        (BomFormat::Json, version) => legacy::parse_legacy(input, BomFormat::Json, version),
    }
}

pub fn parse_path(path: &Path) -> Result<ParsedBom, ConversionError> {
    parse_bytes(&fs::read(path)?, None)
}

pub fn convert_bytes(
    input: &[u8],
    input_format: Option<BomFormat>,
    output_format: BomFormat,
    output_version: Option<SpecVersion>,
) -> Result<ConversionResult, ConversionError> {
    let parsed = parse_bytes(input, input_format)?;
    let target_version = output_version.unwrap_or(parsed.spec_version);
    let warnings = collect_loss_warnings(&parsed, target_version);
    let output = match output_format {
        BomFormat::Json => {
            serde_json::to_vec_pretty(&minimal_document(&parsed.components, target_version))?
        }
        BomFormat::Xml => serialize_xml(&parsed.components, target_version),
    };
    Ok(ConversionResult { output, warnings })
}

fn detect_format(input: &[u8]) -> BomFormat {
    match input.iter().find(|byte| !byte.is_ascii_whitespace()) {
        Some(b'<') => BomFormat::Xml,
        _ => BomFormat::Json,
    }
}

fn is_modern_xml_compatibility_error(error: &ConversionError) -> bool {
    let message = error.to_string();
    message.contains("missing field `version`") || message.contains("required field version")
}

fn minimal_document(components: &[BomComponent], version: SpecVersion) -> Value {
    let values: Vec<Value> = components
        .iter()
        .map(|component| {
            let mut object = Map::new();
            object.insert("type".to_string(), Value::String("library".to_string()));
            if version >= SpecVersion::V1_5 {
                if let Some(reference) = &component.bom_ref {
                    object.insert("bom-ref".to_string(), Value::String(reference.clone()));
                }
            }
            if let Some(group) = &component.group {
                object.insert("group".to_string(), Value::String(group.clone()));
            }
            object.insert("name".to_string(), Value::String(component.name.clone()));
            if let Some(component_version) = &component.version {
                object.insert(
                    "version".to_string(),
                    Value::String(component_version.clone()),
                );
            }
            if let Some(purl) = &component.purl {
                object.insert("purl".to_string(), Value::String(purl.clone()));
            }
            Value::Object(object)
        })
        .collect();
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": version.to_string(),
        "version": 1,
        "components": values,
    })
}

fn serialize_xml(components: &[BomComponent], version: SpecVersion) -> Vec<u8> {
    let mut output = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    output.push_str(&format!(
        "<bom xmlns=\"http://cyclonedx.org/schema/bom/{}\" version=\"1\">\n",
        version
    ));
    if components.is_empty() {
        output.push_str("</bom>\n");
        return output.into_bytes();
    }
    output.push_str("  <components>\n");
    for component in components {
        output.push_str("    <component type=\"library\"");
        if version >= SpecVersion::V1_5 {
            if let Some(reference) = &component.bom_ref {
                output.push_str(&format!(" bom-ref=\"{}\"", escape_xml(reference)));
            }
        }
        output.push_str(">\n");
        if let Some(group) = &component.group {
            output.push_str(&format!("      <group>{}</group>\n", escape_xml(group)));
        }
        output.push_str(&format!(
            "      <name>{}</name>\n",
            escape_xml(&component.name)
        ));
        if let Some(version) = &component.version {
            output.push_str(&format!(
                "      <version>{}</version>\n",
                escape_xml(version)
            ));
        }
        if let Some(purl) = &component.purl {
            output.push_str(&format!("      <purl>{}</purl>\n", escape_xml(purl)));
        }
        output.push_str("    </component>\n");
    }
    output.push_str("  </components>\n</bom>\n");
    output.into_bytes()
}

fn escape_xml(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn collect_loss_warnings(
    parsed: &ParsedBom,
    target_version: SpecVersion,
) -> Vec<ConversionWarning> {
    let mut warnings = Vec::new();
    if target_version < SpecVersion::V1_5
        && parsed
            .components
            .iter()
            .any(|component| component.bom_ref.is_some())
    {
        warnings.push(ConversionWarning::new(
            "bom-ref is omitted because it is unavailable in the selected target version",
        ));
    }
    if let Some(object) = parsed.document.as_object() {
        for key in object.keys() {
            if !matches!(
                key.as_str(),
                "bomFormat" | "specVersion" | "version" | "components"
            ) {
                warnings.push(ConversionWarning::at(
                    key,
                    "optional field is omitted from the normalized output",
                ));
            }
        }
    }
    for component in &parsed.components {
        if let Some(object) = component.raw.as_object() {
            for key in object.keys() {
                if !matches!(
                    key.as_str(),
                    "bom-ref" | "group" | "name" | "type" | "version" | "purl"
                ) {
                    warnings.push(ConversionWarning::at(
                        format!("components[{}].{}", component.name, key),
                        "optional field is omitted from the normalized output",
                    ));
                }
            }
        }
    }
    warnings
}
