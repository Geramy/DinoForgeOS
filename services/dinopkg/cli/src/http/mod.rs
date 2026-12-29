//! HTTP/1.1 client, SSE/WebSocket streaming, and verified HTTPS CA bundle resolution.

mod client;
mod stream;
mod tls;

pub use client::{
    DEFAULT_HUB_URL, HttpResponse, ParsedUrl, get_bytes, get_json, http_request, join_url,
    post_json,
};
pub use stream::{stream_sse, stream_sse_over_io, stream_ws, stream_ws_over_io};
pub use tls::{connect_tls_stream, resolve_https_ca_bundle};
