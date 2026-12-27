//! Shared by the route tests (`api`, `e2e_hostile`, `journey`, `pace`).

use std::sync::Arc;

use server::AppState;

/// The router as shipped, with one thing in front of it: a request that names no vault
/// session is given the one that is open as the request arrives.
///
/// Since ticket 06 of vault-and-scan-follow-ups the server refuses a vault route unless the
/// request names the open vault session (`server::VAULT_HEADER`, the generation
/// `/api/vault/status` gives). These tests are about what a route does, and each speaks
/// for whichever vault its server holds at that moment, as it did before the header
/// existed. Naming it here, once, keeps every request of every test bound without a line
/// at each of them.
///
/// A request that already names a session is passed on untouched. The tests of the
/// refusal itself do not use this: they serve `server::build_router` and name the session
/// in each request (`start_two_vaults` in `api.rs`).
pub fn router(state: Arc<AppState>) -> axum::Router {
    let app = server::build_router(state.clone());
    app.layer(axum::middleware::from_fn(move |mut req: axum::extract::Request, next: axum::middleware::Next| {
        let state = state.clone();
        async move {
            if !req.headers().contains_key(server::VAULT_HEADER) {
                req.headers_mut().insert(server::VAULT_HEADER, state.generation().into());
            }
            next.run(req).await
        }
    }))
}
