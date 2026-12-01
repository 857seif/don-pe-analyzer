use std::fmt;
use std::path::PathBuf;

/// Unified error type used by both the CLI and the GUI.
#[derive(Debug, Clone)]
pub enum AppError {
    /// The RetDec installation could not be found or is incomplete.
    Install(String),
    /// A bad/missing command line argument.
    Usage(String),
    /// A file system problem.
    Io { path: PathBuf, message: String },
    /// The wrapped RetDec process failed.
    Process { code: Option<i32>, message: String },
    /// An internal bug (should not happen).
    Internal(String),
}

impl AppError {
    pub fn exit_code(&self) -> i32 {
        match self {
            AppError::Usage(_) => 2,
            AppError::Install(_) => 3,
            AppError::Process { code, .. } => code.unwrap_or(1),
            AppError::Io { .. } | AppError::Internal(_) => 1,
        }
    }

    pub fn title(&self) -> &'static str {
        match self {
            AppError::Install(_) => "RetDec installation error",
            AppError::Usage(_) => "Invalid arguments",
            AppError::Io { .. } => "File system error",
            AppError::Process { .. } => "RetDec failed",
            AppError::Internal(_) => "Internal error",
        }
    }
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::Install(s) => write!(f, "{}", s),
            AppError::Usage(s) => write!(f, "{}", s),
            AppError::Io { path, message } => {
                write!(f, "{}: {}", path.display(), message)
            }
            AppError::Process { code, message } => match code {
                Some(c) => write!(f, "{} (exit code {})", message, c),
                None => write!(f, "{}", message),
            },
            AppError::Internal(s) => write!(f, "{}", s),
        }
    }
}

impl std::error::Error for AppError {}

pub type Result<T> = std::result::Result<T, AppError>;

impl From<std::io::Error> for AppError {
    fn from(e: std::io::Error) -> Self {
        AppError::Internal(e.to_string())
    }
}
