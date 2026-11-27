use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Debug, Serialize)]
pub struct ErrorBody {
    pub error: String,
    pub code: String,
    pub message: String,
    pub transient: bool,
    pub retry_after: Option<u64>,
    pub hint: Option<String>,
}

#[derive(Debug)]
pub enum ApiError {
    BadRequest(String),
    Unauthorized,
    NotFound(String),
    Conflict(String),
    MethodNotAllowed,
    BadGateway(String),
    Internal(anyhow::Error),
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message, transient) = match self {
            Self::BadRequest(message) => (StatusCode::BAD_REQUEST, "bad_request", message, false),
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "unauthorized",
                "invalid or missing API token".to_owned(),
                false,
            ),
            Self::NotFound(message) => (StatusCode::NOT_FOUND, "not_found", message, false),
            Self::Conflict(message) => (StatusCode::CONFLICT, "conflict", message, false),
            Self::MethodNotAllowed => (
                StatusCode::METHOD_NOT_ALLOWED,
                "method_not_allowed",
                "method not allowed for this route".to_owned(),
                false,
            ),
            Self::BadGateway(message) => (StatusCode::BAD_GATEWAY, "bad_gateway", message, true),
            Self::Internal(error) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal_error",
                error.to_string(),
                true,
            ),
        };
        (
            status,
            Json(ErrorBody {
                error: code.to_owned(),
                code: code.to_owned(),
                message,
                transient,
                retry_after: transient.then_some(1),
                hint: transient.then_some(
                    "retry the request; the server may be temporarily unavailable".to_owned(),
                ),
            }),
        )
            .into_response()
    }
}

impl From<anyhow::Error> for ApiError {
    fn from(value: anyhow::Error) -> Self {
        Self::Internal(value)
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(value: sqlx::Error) -> Self {
        Self::Internal(value.into())
    }
}
