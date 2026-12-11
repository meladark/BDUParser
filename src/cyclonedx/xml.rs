use std::{collections::HashSet, str::FromStr};

use quick_xml::{Reader, events::Event};
use serde_json::{Map, Value};

use super::{BomComponent, BomFormat, ConversionError, ParsedBom, SpecVersion};

#[derive(Default)]
struct ComponentFrame {
    order: usize,
    bom_ref: Option<String>,
    group: Option<String>,
    name: Option<String>,
    version: Option<String>,
    purl: Option<String>,
    omitted_fields: Vec<String>,
}

pub(crate) fn detect_spec_version(input: &[u8]) -> Result<SpecVersion, ConversionError> {
    let mut reader = Reader::from_reader(input);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(start)) | Ok(Event::Empty(start)) => {
                if start.local_name().as_ref() != b"bom" {
                    return Err(ConversionError::InvalidDocument(
                        "XML root element must be 'bom'".to_string(),
                    ));
                }
                for attribute in start.attributes().with_checks(false) {
                    let attribute = attribute
                        .map_err(|error| ConversionError::InvalidDocument(error.to_string()))?;
                    let value = attribute
                        .unescape_value()
                        .map_err(|error| ConversionError::InvalidDocument(error.to_string()))?;
                    if attribute.key.as_ref() == b"xmlns"
                        || attribute.key.local_name().as_ref() == b"xmlns"
                    {
                        if let Some(version) = value.rsplit('/').next() {
                            return SpecVersion::from_str(version);
                        }
                    }
                }
                return Err(ConversionError::MissingRequiredField(
                    "XML CycloneDX namespace/specVersion".to_string(),
                ));
            }
            Ok(Event::Eof) => break,
            Err(error) => {
                return Err(ConversionError::InvalidDocument(error.to_string()));
            }
            _ => buffer.clear(),
        }
    }
    Err(ConversionError::InvalidDocument(
        "XML document is empty".to_string(),
    ))
}

pub(crate) fn parse_xml(input: &[u8], version: SpecVersion) -> Result<ParsedBom, ConversionError> {
    let mut reader = Reader::from_reader(input);
    reader.config_mut().trim_text(true);
    let mut buffer = Vec::new();
    let mut stack: Vec<ComponentFrame> = Vec::new();
    let mut completed: Vec<ComponentFrame> = Vec::new();
    let mut current_field: Option<String> = None;
    let mut current_text = String::new();
    let mut order = 0;

    loop {
        match reader.read_event_into(&mut buffer) {
            Ok(Event::Start(start)) => {
                let local_name = local_name(start.name().as_ref());
                if local_name == "component" {
                    let mut frame = ComponentFrame {
                        order,
                        ..ComponentFrame::default()
                    };
                    order += 1;
                    for attribute in start.attributes().with_checks(false) {
                        let attribute = attribute
                            .map_err(|error| ConversionError::InvalidDocument(error.to_string()))?;
                        if attribute.key.local_name().as_ref() == b"bom-ref" {
                            frame.bom_ref = Some(
                                attribute
                                    .unescape_value()
                                    .map_err(|error| {
                                        ConversionError::InvalidDocument(error.to_string())
                                    })?
                                    .into_owned(),
                            );
                        }
                    }
                    stack.push(frame);
                } else if let Some(frame) = stack.last_mut() {
                    if matches!(local_name.as_str(), "group" | "name" | "version" | "purl") {
                        current_field = Some(local_name.to_string());
                        current_text.clear();
                    } else if local_name != "component"
                        && !frame.omitted_fields.contains(&local_name)
                    {
                        frame.omitted_fields.push(local_name);
                    }
                }
            }
            Ok(Event::Empty(empty)) => {
                if local_name(empty.name().as_ref()) == "component" {
                    let mut frame = ComponentFrame {
                        order,
                        ..ComponentFrame::default()
                    };
                    order += 1;
                    for attribute in empty.attributes().with_checks(false) {
                        let attribute = attribute
                            .map_err(|error| ConversionError::InvalidDocument(error.to_string()))?;
                        if attribute.key.local_name().as_ref() == b"bom-ref" {
                            frame.bom_ref = Some(
                                attribute
                                    .unescape_value()
                                    .map_err(|error| {
                                        ConversionError::InvalidDocument(error.to_string())
                                    })?
                                    .into_owned(),
                            );
                        }
                    }
                    completed.push(frame);
                }
            }
            Ok(Event::Text(text)) => {
                if current_field.is_some() {
                    current_text.push_str(
                        &text
                            .unescape()
                            .map_err(|error| ConversionError::InvalidDocument(error.to_string()))?,
                    );
                }
            }
            Ok(Event::End(end)) => {
                let local_name = local_name(end.name().as_ref());
                if let Some(field) = current_field.take() {
                    if matches!(local_name.as_str(), "group" | "name" | "version" | "purl") {
                        if let Some(frame) = stack.last_mut() {
                            let value = if current_text.is_empty() {
                                None
                            } else {
                                Some(current_text.clone())
                            };
                            match field.as_str() {
                                "group" => frame.group = value,
                                "name" => frame.name = value,
                                "version" => frame.version = value,
                                "purl" => frame.purl = value,
                                _ => {}
                            }
                        }
                        current_text.clear();
                        continue;
                    }
                }
                if local_name == "component" {
                    if let Some(frame) = stack.pop() {
                        completed.push(frame);
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(error) => return Err(ConversionError::InvalidDocument(error.to_string())),
            _ => {}
        }
        buffer.clear();
    }

    completed.sort_by_key(|component| component.order);
    let mut identities = HashSet::new();
    let mut components = Vec::new();
    for component in completed {
        let name = component.name.clone().ok_or_else(|| {
            ConversionError::MissingRequiredField("components[].name".to_string())
        })?;
        let identity = component.bom_ref.clone().unwrap_or_else(|| {
            format!(
                "{}\u{0}{}\u{0}{}",
                name,
                component.version.as_deref().unwrap_or_default(),
                component.purl.as_deref().unwrap_or_default()
            )
        });
        if identities.insert(identity) {
            let raw = component_value(&component, name.clone());
            components.push(BomComponent {
                bom_ref: component.bom_ref,
                group: component.group,
                name: name.clone(),
                version: component.version.clone(),
                purl: component.purl.clone(),
                raw,
            });
        }
    }

    Ok(ParsedBom {
        format: BomFormat::Xml,
        spec_version: version,
        components,
        document: Value::Null,
    })
}

fn component_value(component: &ComponentFrame, name: String) -> Value {
    let mut object = Map::new();
    object.insert("name".to_string(), Value::String(name));
    if let Some(reference) = &component.bom_ref {
        object.insert("bom-ref".to_string(), Value::String(reference.clone()));
    }
    if let Some(group) = &component.group {
        object.insert("group".to_string(), Value::String(group.clone()));
    }
    if let Some(version) = &component.version {
        object.insert("version".to_string(), Value::String(version.clone()));
    }
    if let Some(purl) = &component.purl {
        object.insert("purl".to_string(), Value::String(purl.clone()));
    }
    if !component.omitted_fields.is_empty() {
        object.insert(
            "_omitted_fields".to_string(),
            Value::Array(
                component
                    .omitted_fields
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
    }
    Value::Object(object)
}

fn local_name(name: &[u8]) -> String {
    std::str::from_utf8(name)
        .unwrap_or_default()
        .rsplit(':')
        .next()
        .unwrap_or_default()
        .to_string()
}
