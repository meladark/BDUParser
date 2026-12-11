use std::collections::HashSet;
use std::str::FromStr;

use serde_json::Value;

use super::{BomComponent, BomFormat, ConversionError, ParsedBom, SpecVersion};

pub(crate) fn detect_spec_version(document: &Value) -> Result<SpecVersion, ConversionError> {
    let object = document
        .as_object()
        .ok_or_else(|| ConversionError::InvalidDocument("BOM must be a JSON object".to_string()))?;
    if object.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err(ConversionError::InvalidDocument(
            "field 'bomFormat' must be 'CycloneDX'".to_string(),
        ));
    }
    let version = object
        .get("specVersion")
        .and_then(Value::as_str)
        .ok_or_else(|| ConversionError::MissingRequiredField("specVersion".to_string()))?;
    SpecVersion::from_str(version)
}

pub(crate) fn parse_json(input: &[u8]) -> Result<ParsedBom, ConversionError> {
    let document: Value = serde_json::from_slice(input)?;
    let version = detect_spec_version(&document)?;
    let mut components = Vec::new();
    let mut identities = HashSet::new();
    collect_json_components(&document, &mut components, &mut identities)?;
    Ok(ParsedBom {
        format: BomFormat::Json,
        spec_version: version,
        components,
        document,
    })
}

pub(crate) fn collect_json_components(
    document: &Value,
    components: &mut Vec<BomComponent>,
    identities: &mut HashSet<String>,
) -> Result<(), ConversionError> {
    let object = document
        .as_object()
        .ok_or_else(|| ConversionError::InvalidDocument("BOM must be a JSON object".to_string()))?;
    if object.get("bomFormat").and_then(Value::as_str) != Some("CycloneDX") {
        return Err(ConversionError::InvalidDocument(
            "field 'bomFormat' must be 'CycloneDX'".to_string(),
        ));
    }

    if let Some(metadata_component) = object
        .get("metadata")
        .and_then(Value::as_object)
        .and_then(|metadata| metadata.get("component"))
    {
        collect_json_component(metadata_component, components, identities)?;
    }
    if let Some(root_components) = object.get("components").and_then(Value::as_array) {
        for component in root_components {
            collect_json_component(component, components, identities)?;
        }
    }
    Ok(())
}

fn collect_json_component(
    value: &Value,
    components: &mut Vec<BomComponent>,
    identities: &mut HashSet<String>,
) -> Result<(), ConversionError> {
    let object = value.as_object().ok_or_else(|| {
        ConversionError::InvalidDocument("component must be a JSON object".to_string())
    })?;
    let name = object
        .get("name")
        .and_then(Value::as_str)
        .filter(|name| !name.trim().is_empty())
        .ok_or_else(|| ConversionError::MissingRequiredField("components[].name".to_string()))?;
    let bom_ref = object
        .get("bom-ref")
        .and_then(Value::as_str)
        .map(str::to_string);
    let version = object
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_string);
    let purl = object
        .get("purl")
        .and_then(Value::as_str)
        .map(str::to_string);
    let identity = bom_ref.clone().unwrap_or_else(|| {
        format!(
            "{}\u{0}{}\u{0}{}",
            name,
            version.as_deref().unwrap_or_default(),
            purl.as_deref().unwrap_or_default()
        )
    });
    if identities.insert(identity) {
        components.push(BomComponent {
            bom_ref,
            group: object
                .get("group")
                .and_then(Value::as_str)
                .map(str::to_string),
            name: name.to_string(),
            version,
            purl,
            raw: value.clone(),
        });
    }

    if let Some(children) = object.get("components").and_then(Value::as_array) {
        for child in children {
            collect_json_component(child, components, identities)?;
        }
    }
    Ok(())
}
