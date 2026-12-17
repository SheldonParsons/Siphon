use std::fmt;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug)]
pub enum Error {
    Locked,
    NotInitialized,
    InvalidPassword,
    NotFound(String),
    DuplicateHandle(String),
    InvalidInput(String),
    PolicyDenied(String),
    AiWriteDisabled(String),
    ApprovalRequired(String),
    DomainBlocked(String),
    Crypto(String),
    Db(rusqlite::Error),
    Json(serde_json::Error),
    Io(std::io::Error),
    Keychain(String),
}

impl Error {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Locked => "LOCKED",
            Self::NotInitialized => "NOT_INITIALIZED",
            Self::InvalidPassword => "INVALID_PASSWORD",
            Self::NotFound(_) => "NOT_FOUND",
            Self::DuplicateHandle(_) => "DUPLICATE_HANDLE",
            Self::InvalidInput(_) => "INVALID_INPUT",
            Self::PolicyDenied(_) => "POLICY_DENIED",
            Self::AiWriteDisabled(_) => "AI_WRITE_DISABLED",
            Self::ApprovalRequired(_) => "APPROVAL_REQUIRED",
            Self::DomainBlocked(_) => "DOMAIN_BLOCKED",
            Self::Crypto(_) => "CRYPTO_ERROR",
            Self::Db(_) => "DB_ERROR",
            Self::Json(_) => "JSON_ERROR",
            Self::Io(_) => "IO_ERROR",
            Self::Keychain(_) => "KEYCHAIN_ERROR",
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Locked => write!(f, "vault is locked"),
            Self::NotInitialized => write!(f, "vault is not initialized"),
            Self::InvalidPassword => write!(f, "invalid master password"),
            Self::NotFound(m)
            | Self::DuplicateHandle(m)
            | Self::InvalidInput(m)
            | Self::PolicyDenied(m)
            | Self::AiWriteDisabled(m)
            | Self::ApprovalRequired(m)
            | Self::DomainBlocked(m)
            | Self::Crypto(m)
            | Self::Keychain(m) => write!(f, "{m}"),
            Self::Db(e) => write!(f, "database error: {e}"),
            Self::Json(e) => write!(f, "json error: {e}"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for Error {}
impl From<rusqlite::Error> for Error { fn from(e: rusqlite::Error) -> Self { Self::Db(e) } }
impl From<serde_json::Error> for Error { fn from(e: serde_json::Error) -> Self { Self::Json(e) } }
impl From<std::io::Error> for Error { fn from(e: std::io::Error) -> Self { Self::Io(e) } }
