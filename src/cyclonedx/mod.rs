mod error;
mod model;
pub mod modern;

pub use error::{ConversionError, ConversionWarning};
pub use model::{BomComponent, BomFormat, ConversionResult, ParsedBom, SpecVersion};
pub use modern::parse_modern;
