//! API error type: maps internal errors to HTTP responses.

use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::Json;

/// An API error: an HTTP status + a JSON `{ "error": "..." }` body.
#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }

    pub fn bad_request(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, msg)
    }
    pub fn not_found(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, msg)
    }
    pub fn unauthorized(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::UNAUTHORIZED, msg)
    }
    pub fn conflict(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, msg)
    }
    pub fn internal(msg: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, msg)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let body = Json(serde_json::json!({ "error": self.message }));
        let mut response = (self.status, body).into_response();
        // The request log quotes the refusal without reading the body back (D93).
        response.extensions_mut().insert(crate::trail::ApiErrorText(self.message));
        response
    }
}

/// Result alias for handlers.
pub type ApiResult<T> = std::result::Result<T, ApiError>;

// Allow `?` on the various crate errors, mapping them to 500s (or sensible statuses).
macro_rules! from_err {
    ($t:ty, $ctor:ident) => {
        impl From<$t> for ApiError {
            fn from(e: $t) -> Self {
                ApiError::$ctor(e.to_string())
            }
        }
    };
}
from_err!(store::Error, internal);
from_err!(wallet::Error, bad_request);
from_err!(chain::Error, internal);
from_err!(planner::Error, bad_request);
from_err!(trezor::Error, internal);
from_err!(rusqlite::Error, internal);

impl From<engine::Error> for ApiError {
    fn from(e: engine::Error) -> Self {
        match e {
            engine::Error::TxNotFound(_) | engine::Error::PlanNotFound(_) => ApiError::not_found(e.to_string()),
            engine::Error::PlanAlreadyStarted { .. }
            | engine::Error::PlanNotStartable { .. }
            | engine::Error::PaceRefused { .. }
            | engine::Error::PaceNotChangeable { .. }
            | engine::Error::WaitingSendsChanged { .. }
            | engine::Error::WindowsChanged { .. }
            | engine::Error::RedrawRefused { .. }
            | engine::Error::RedrawNotPossible { .. } => ApiError::conflict(e.to_string()),
            engine::Error::IllegalTransition { .. } => ApiError::conflict(e.to_string()),
            engine::Error::DoubleSpend(_) => ApiError::conflict(e.to_string()),
            engine::Error::Paused => ApiError::conflict(e.to_string()),
            other => ApiError::internal(other.to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// D127: a schedule drawn for other sends than the ones waiting is a 409 with the
    /// refusal's own words (the route cannot reach it until the card passes a shown schedule).
    #[test]
    fn waiting_sends_changed_is_a_conflict_with_its_words() {
        let e = ApiError::from(engine::Error::WaitingSendsChanged { plan_id: 1 });
        assert_eq!(e.status, StatusCode::CONFLICT);
        assert_eq!(e.message, "the waiting sends changed since this schedule was drawn — nothing was moved");
    }
}
