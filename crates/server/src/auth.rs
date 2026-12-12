//! Per-run token auth. Every API route (except `/health` and the UI assets) requires the
//! `X-Longship-Token` header to match the token generated at startup. This defends against
//! other local processes / browser tabs driving the API (spec §5).

use axum::body::Body;
use axum::extract::State;
use axum::http::Request;
use axum::middleware::Next;
use axum::response::Response;
use std::sync::Arc;

use crate::error::ApiError;
use crate::state::AppState;

/// The header carrying the per-run token.
pub const TOKEN_HEADER: &str = "x-longship-token";

/// Axum middleware: reject requests without a matching token.
pub async fn require_token(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Result<Response, ApiError> {
    let provided = req
        .headers()
        .get(TOKEN_HEADER)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    // Constant-time comparison: fold XORs across the full length instead of short-circuiting
    // on the first mismatch, so response timing leaks nothing about the matching prefix.
    // (The length check leaks only the token's length, which is fixed and public.)
    if provided.len() == state.auth_token.len()
        && provided
            .as_bytes()
            .iter()
            .zip(state.auth_token.as_bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    {
        Ok(next.run(req).await)
    } else {
        // Counted for the hourly digest, never written per request (D93).
        state.trail_unauthorized();
        Err(ApiError::unauthorized(
            "missing or invalid X-Longship-Token header",
        ))
    }
}
