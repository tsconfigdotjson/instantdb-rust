//! Legacy's request-body JSON gate: core.clj:217-220 wraps every route
//! (except the raw-body uploads) in ring-json's `wrap-json-body`, which
//! reads a body whose content type matches `^application/(.+\+)?json` and,
//! when it does not parse, answers `400 text/plain "Malformed JSON in request
//! body."` before routing, authentication or any parameter check runs. The
//! handlers here parse their own bodies (after the path / auth checks), so a
//! malformed body used to surface as whatever check came first, or as a
//! JSON `param-malformed`, depending on the route (fuzz-dash nightly seeds).

use axum::body::Body;
use axum::extract::Request;
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

/// ring-json `json-request?`: `(re-find #"^application/(.+\+)?json" type)`.
pub(crate) fn is_json_content_type(content_type: &str) -> bool {
    let Some(rest) = content_type.strip_prefix("application/") else {
        return false;
    };
    if rest.starts_with("json") {
        return true;
    }
    // `(.+\+)?json`: some non-empty run ending in `+` right before `json`
    rest.match_indices("+json").any(|(i, _)| i > 0)
}

/// Whether ring-json (cheshire / Jackson) reads the body: an empty or
/// whitespace-only body reads as nil, otherwise the first JSON value must
/// parse (Jackson stops after it, so trailing text is not checked).
pub(crate) fn body_parses(bytes: &[u8]) -> bool {
    if bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return true;
    }
    matches!(
        serde_json::Deserializer::from_slice(bytes)
            .into_iter::<serde_json::Value>()
            .next(),
        Some(Ok(_))
    )
}

pub(crate) async fn guard(req: Request, next: Next, limit: usize) -> Response {
    let json = req
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(is_json_content_type)
        .unwrap_or(false);
    if !json {
        return next.run(req).await;
    }
    let (parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, limit).await {
        Ok(b) => b,
        Err(_) => return (StatusCode::PAYLOAD_TOO_LARGE, "length limit exceeded").into_response(),
    };
    // numbers and lone surrogates read like legacy's Jackson reader
    // (instant_core::client_json); the body is rewritten only when that
    // changes the value, so routes that sign or hash the raw body see it
    // byte for byte otherwise
    let bytes = match std::str::from_utf8(&bytes)
        .ok()
        .map(instant_core::client_json::parse_client_json_tracked)
    {
        Some(Ok((v, true))) => {
            axum::body::Bytes::from(serde_json::to_vec(&v).expect("a Value serializes"))
        }
        _ => bytes,
    };
    if !body_parses(&bytes) {
        return (
            StatusCode::BAD_REQUEST,
            [(header::CONTENT_TYPE, "text/plain")],
            "Malformed JSON in request body.",
        )
            .into_response();
    }
    next.run(Request::from_parts(parts, Body::from(bytes)))
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_content_types_match_ring_json() {
        assert!(is_json_content_type("application/json"));
        assert!(is_json_content_type("application/json; charset=utf-8"));
        assert!(is_json_content_type("application/vnd.api+json"));
        assert!(!is_json_content_type("application/+json"));
        assert!(!is_json_content_type("text/json"));
        assert!(!is_json_content_type("application/octet-stream"));
    }

    #[test]
    fn bodies_parse_like_cheshire() {
        assert!(body_parses(b""));
        assert!(body_parses(b"  \n"));
        assert!(body_parses(b"{}"));
        assert!(body_parses(b"null"));
        assert!(body_parses(b"\"str\""));
        assert!(body_parses(b"[] trailing"));
        assert!(!body_parses(b"{"));
        assert!(!body_parses(b"{\"a\":"));
        assert!(!body_parses(b"nope"));
    }
}
