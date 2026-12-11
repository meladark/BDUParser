use super::{BomFormat, ConversionError, ParsedBom, SpecVersion};

pub(crate) fn parse_legacy(
    input: &[u8],
    format: BomFormat,
    version: SpecVersion,
) -> Result<ParsedBom, ConversionError> {
    match format {
        BomFormat::Json => {
            let parsed = super::json::parse_json(input)?;
            if parsed.spec_version != version {
                return Err(ConversionError::InvalidDocument(format!(
                    "requested version {} does not match document version {}",
                    version, parsed.spec_version
                )));
            }
            Ok(parsed)
        }
        BomFormat::Xml => super::xml::parse_xml(input, version),
    }
}
