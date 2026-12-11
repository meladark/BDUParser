use std::collections::{HashMap, HashSet};

use cyclonedx_bom::prelude::{Bom, Component};
use serde_json::{Map, Value, json};

use super::{BomComponent, BomFormat, ConversionError, ParsedBom, SpecVersion};

pub fn parse_modern(
    input: &[u8],
    format: BomFormat,
    version: SpecVersion,
) -> Result<ParsedBom, ConversionError> {
    let cyclonedx_version = to_cyclonedx_version(version)?;
    let raw_document = match format {
        BomFormat::Json => serde_json::from_slice::<Value>(input)?,
        BomFormat::Xml => Value::Null,
    };

    let bom = match format {
        BomFormat::Json => Bom::parse_from_json_with_version(input, cyclonedx_version)
            .map_err(|error| error.to_string()),
        BomFormat::Xml => Bom::parse_from_xml_with_version(input, cyclonedx_version)
            .map_err(|error| error.to_string()),
    };

    let raw_components = build_raw_component_index(&raw_document);
    let mut components = Vec::new();
    let mut identities = HashSet::new();

    match bom {
        Ok(bom) => {
            if let Some(metadata) = &bom.metadata {
                if let Some(component) = &metadata.component {
                    collect_component(
                        component,
                        &raw_components,
                        &mut components,
                        &mut identities,
                    )?;
                }
            }

            if let Some(root_components) = &bom.components {
                for component in &root_components.0 {
                    collect_component(
                        component,
                        &raw_components,
                        &mut components,
                        &mut identities,
                    )?;
                }
            }
        }
        Err(error) if format == BomFormat::Json => {
            collect_json_components(&raw_document, &mut components, &mut identities)?;
            if components.is_empty() {
                return Err(ConversionError::InvalidDocument(error));
            }
        }
        Err(error) => return Err(ConversionError::InvalidDocument(error)),
    }

    let document = match raw_document {
        Value::Null => build_document_from_components(&components, version),
        document => document,
    };

    Ok(ParsedBom {
        format,
        spec_version: version,
        components,
        document,
    })
}

fn collect_json_components(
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

fn to_cyclonedx_version(
    version: SpecVersion,
) -> Result<cyclonedx_bom::prelude::SpecVersion, ConversionError> {
    match version {
        SpecVersion::V1_3 => Ok(cyclonedx_bom::prelude::SpecVersion::V1_3),
        SpecVersion::V1_4 => Ok(cyclonedx_bom::prelude::SpecVersion::V1_4),
        SpecVersion::V1_5 => Ok(cyclonedx_bom::prelude::SpecVersion::V1_5),
        SpecVersion::V1_6 => Ok(cyclonedx_bom::prelude::SpecVersion::V1_6),
        SpecVersion::V1_7 => Ok(cyclonedx_bom::prelude::SpecVersion::V1_7),
        version => Err(ConversionError::UnsupportedSpecVersion(version.to_string())),
    }
}

fn build_raw_component_index(document: &Value) -> HashMap<String, Value> {
    let mut index = HashMap::new();
    collect_raw_components(document, &mut index);
    index
}

fn collect_raw_components(value: &Value, index: &mut HashMap<String, Value>) {
    match value {
        Value::Object(object) => {
            if let Some(reference) = object.get("bom-ref").and_then(Value::as_str) {
                index.insert(reference.to_string(), value.clone());
            }
            for child in object.values() {
                collect_raw_components(child, index);
            }
        }
        Value::Array(values) => {
            for child in values {
                collect_raw_components(child, index);
            }
        }
        _ => {}
    }
}

fn collect_component(
    component: &Component,
    raw_components: &HashMap<String, Value>,
    components: &mut Vec<BomComponent>,
    identities: &mut HashSet<String>,
) -> Result<(), ConversionError> {
    let name = component.name.to_string();
    if name.trim().is_empty() {
        return Err(ConversionError::MissingRequiredField(
            "components[].name".to_string(),
        ));
    }

    let bom_ref = component.bom_ref.clone();
    let version = component.version.as_ref().map(ToString::to_string);
    let purl = component.purl.as_ref().map(ToString::to_string);
    let identity = bom_ref.clone().unwrap_or_else(|| {
        format!(
            "{}\u{0}{}\u{0}{}",
            name,
            version.as_deref().unwrap_or_default(),
            purl.as_deref().unwrap_or_default()
        )
    });

    if identities.insert(identity) {
        let raw = bom_ref
            .as_ref()
            .and_then(|reference| raw_components.get(reference))
            .cloned()
            .unwrap_or_else(|| {
                json!({
                    "bom-ref": bom_ref,
                    "group": component.group.as_ref().map(ToString::to_string),
                    "name": name,
                    "version": version,
                    "purl": purl,
                })
            });
        components.push(BomComponent {
            bom_ref,
            group: component.group.as_ref().map(ToString::to_string),
            name,
            version,
            purl,
            raw,
        });
    }

    if let Some(children) = &component.components {
        for child in &children.0 {
            collect_component(child, raw_components, components, identities)?;
        }
    }

    Ok(())
}

fn build_document_from_components(components: &[BomComponent], version: SpecVersion) -> Value {
    let values: Vec<Value> = components
        .iter()
        .map(|component| {
            let mut object = Map::new();
            object.insert("name".to_string(), Value::String(component.name.clone()));
            if let Some(reference) = &component.bom_ref {
                object.insert("bom-ref".to_string(), Value::String(reference.clone()));
            }
            if let Some(group) = &component.group {
                object.insert("group".to_string(), Value::String(group.clone()));
            }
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
