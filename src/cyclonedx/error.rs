use std::{fmt, io};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConversionError {
    #[error("unsupported BOM format: {0}")]
    UnsupportedFormat(String),
    #[error("unsupported CycloneDX specification version: {0}")]
    UnsupportedSpecVersion(String),
    #[error("required CycloneDX field is missing: {0}")]
    MissingRequiredField(String),
    #[error("invalid CycloneDX document: {0}")]
    InvalidDocument(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConversionWarning {
    pub path: Option<String>,
    pub message: String,
}

impl ConversionWarning {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            path: None,
            message: message.into(),
        }
    }

    pub fn at(path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            path: Some(path.into()),
            message: message.into(),
        }
    }
}

impl fmt::Display for ConversionWarning {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.path {
            Some(path) => write!(f, "{}: {}", path, self.message),
            None => f.write_str(&self.message),
        }
    }
}
