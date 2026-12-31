use thiserror::Error;

#[derive(Debug, Error)]
pub enum BmcError {
    #[error("No target machine configured. Set one with: machine <host>")]
    NoMachine,

    #[error("HTTP error ({status}): {body}")]
    HttpStatus { status: u16, body: String },

    #[error("Request failed: {0}")]
    Http(#[from] reqwest::Error),

    #[error("SSH error: {0}")]
    Ssh(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("Invalid command arguments: {0}")]
    InvalidArgs(String),
}

pub type Result<T> = std::result::Result<T, BmcError>;
