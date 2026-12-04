use std::fmt;

/// Lightweight error type shared across `catcloud-windivert` and its callers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinDivertError(pub String);

impl WinDivertError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for WinDivertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for WinDivertError {}

impl From<std::io::Error> for WinDivertError {
    fn from(err: std::io::Error) -> Self {
        Self(err.to_string())
    }
}

impl From<String> for WinDivertError {
    fn from(message: String) -> Self {
        Self(message)
    }
}

impl From<&str> for WinDivertError {
    fn from(message: &str) -> Self {
        Self(message.to_string())
    }
}

/// Convenience result alias for `catcloud-windivert` operations.
pub type WinDivertResult<T> = Result<T, WinDivertError>;
