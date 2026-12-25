use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde_json::json;

/// Either something safe to tell the caller, or an internal fault that is only
/// logged.
#[derive(Debug)]
pub enum Error {
    User(StatusCode, String),
    Internal(anyhow::Error),
}

pub type Result<T> = std::result::Result<T, Error>;

pub fn bad(message: impl Into<String>) -> Error {
    Error::User(StatusCode::BAD_REQUEST, message.into())
}

pub fn missing(message: impl Into<String>) -> Error {
    Error::User(StatusCode::NOT_FOUND, message.into())
}

pub fn unauthorized(message: impl Into<String>) -> Error {
    Error::User(StatusCode::UNAUTHORIZED, message.into())
}

pub fn forbidden(message: impl Into<String>) -> Error {
    Error::User(StatusCode::FORBIDDEN, message.into())
}

impl<E: Into<anyhow::Error>> From<E> for Error {
    fn from(error: E) -> Self {
        Self::Internal(error.into())
    }
}

impl IntoResponse for Error {
    fn into_response(self) -> Response {
        let (status, message) = match self {
            Self::User(status, message) => (status, message),
            Self::Internal(error) => {
                tracing::error!(error = format!("{error:#}"), "request failed");
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "something went wrong on the server".into(),
                )
            }
        };
        (status, Json(json!({ "error": message }))).into_response()
    }
}
