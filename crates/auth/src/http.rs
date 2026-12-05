//! Bearer-token authorization for axum routers, such as the witness HTTP API.
//!
//! The caller maps each method and path to the [`Role`] it needs; `None` leaves a route
//! open. mTLS identities are not read here (only gRPC carries them); use tokens.

use std::sync::Arc;

use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use http::StatusCode;

use crate::{Action, Denied, Policy, Role};

const SURFACE: &str = "http";

/// The role a request needs, or `None` for an open route.
pub type RouteRoles = fn(&http::Method, &str) -> Option<Role>;

#[derive(Clone)]
pub struct HttpAuth {
    policy: Arc<Policy>,
    roles: RouteRoles,
}

impl HttpAuth {
    pub fn new(policy: Policy, roles: RouteRoles) -> HttpAuth {
        crate::init();
        HttpAuth {
            policy: Arc::new(policy),
            roles,
        }
    }

    pub fn check(&self, request: &Request) -> Result<(), Denied> {
        let Some(role) = (self.roles)(request.method(), request.uri().path()) else {
            return Ok(());
        };
        let bearer = crate::grpc::bearer_header(request.headers())?;
        let principal = self.policy.authenticate(bearer.as_deref(), None)?;
        self.policy.authorize(principal, Action::Call(role))
    }
}

/// `axum::middleware::from_fn_with_state(auth, arbor_auth::http::middleware)`.
pub async fn middleware(State(auth): State<HttpAuth>, request: Request, next: Next) -> Response {
    match auth.check(&request) {
        Ok(()) => next.run(request).await,
        Err(denied) => {
            denied.count(SURFACE);
            let status = match denied {
                Denied::BadCredentials | Denied::Unauthenticated => StatusCode::UNAUTHORIZED,
                Denied::Malformed => StatusCode::BAD_REQUEST,
                _ => StatusCode::FORBIDDEN,
            };
            (status, denied.reason()).into_response()
        }
    }
}
