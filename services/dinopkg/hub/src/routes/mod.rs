use std::fs;
use std::sync::Arc;

use http::{Method, StatusCode};
use serde::Serialize;
use tokio::io::{AsyncRead, AsyncWrite};

use crate::auth::{
    ChallengeStore, IssueCertRequest, RegisterPublisherRequest, RevokeCertRequest,
    verify_and_issue_cert, verify_and_register_publisher, verify_and_revoke_cert,
};
use crate::db::{PackageRecord, RegistryDb};
use crate::error::{HubError, Result};
use crate::html::render_index_html;
use crate::pki::{HubPki, normalize_serial_hex};
use crate::stream::{StreamBroker, serve_sse, serve_ws};
use crate::verifier::VerificationDispatcher;

mod http_codec;
mod submissions;
use http_codec::{html_ok, json_response, percent_decode, query_param, write_http_response};

/// Shared application state parameterized statically over `D: VerificationDispatcher`.
pub struct HubState<D: VerificationDispatcher> {
    pub db: RegistryDb,
    pub challenges: ChallengeStore,
    pub broker: StreamBroker,
    pub dispatcher: Arc<D>,
    pub pki: Option<Arc<HubPki>>,
}

impl<D: VerificationDispatcher> Clone for HubState<D> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            challenges: self.challenges.clone(),
            broker: self.broker.clone(),
            dispatcher: Arc::clone(&self.dispatcher),
            pki: self.pki.clone(),
        }
    }
}

impl<D: VerificationDispatcher> HubState<D> {
    pub fn new(db: RegistryDb, dispatcher: D) -> Self {
        Self {
            db,
            challenges: ChallengeStore::default(),
            broker: StreamBroker::default(),
            dispatcher: Arc::new(dispatcher),
            pki: None,
        }
    }

    pub fn with_pki(db: RegistryDb, dispatcher: D, pki: HubPki) -> Result<Self> {
        let _ = pki.ensure_initial_crl(&db)?;
        Ok(Self {
            db,
            challenges: ChallengeStore::default(),
            broker: StreamBroker::default(),
            dispatcher: Arc::new(dispatcher),
            pki: Some(Arc::new(pki)),
        })
    }
}

pub struct ParsedHttpRequest {
    pub method: Method,
    pub path: String,
    pub query: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ParsedHttpRequest {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

pub(super) enum RouteOutput {
    Response {
        status: StatusCode,
        content_type: &'static str,
        extra_headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    Sse {
        submission_id: String,
    },
    WebSocket {
        submission_id: String,
        ws_key: String,
    },
}

#[derive(Serialize)]
struct HealthResponse {
    status: &'static str,
    tree_size: u64,
    packages: usize,
}

#[derive(Serialize)]
struct PackageListResponse {
    packages: Vec<PackageRecord>,
}

pub async fn dispatch_http<D, S>(
    state: HubState<D>,
    req: ParsedHttpRequest,
    mut stream: S,
) -> std::io::Result<()>
where
    D: VerificationDispatcher,
    S: AsyncRead + AsyncWrite + Unpin,
{
    match route_request(&state, &req) {
        Ok(RouteOutput::Sse { submission_id }) => {
            serve_sse(stream, &state.db, &state.broker, &submission_id).await
        }
        Ok(RouteOutput::WebSocket {
            submission_id,
            ws_key,
        }) => serve_ws(stream, &state.db, &state.broker, &submission_id, &ws_key).await,
        Ok(RouteOutput::Response {
            status,
            content_type,
            extra_headers,
            body,
        }) => write_http_response(&mut stream, status, content_type, &extra_headers, &body).await,
        Err(err) => {
            let status = err.status_code();
            let body = err.to_json_bytes();
            write_http_response(&mut stream, status, "application/json", &[], &body).await
        }
    }
}

fn route_request<D: VerificationDispatcher>(
    state: &HubState<D>,
    req: &ParsedHttpRequest,
) -> Result<RouteOutput> {
    let segs: Vec<String> = req
        .path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .map(percent_decode)
        .collect::<Result<Vec<_>>>()?;

    match (&req.method, segs.as_slice()) {
        (&Method::GET, []) => {
            let ckpt = state.db.current_checkpoint()?;
            let pubs = state.db.list_publishers()?;
            let subs = state.db.list_recent_submissions(25)?;
            let pkgs = state.db.list_packages(None, None, false)?;
            let html = render_index_html(state.db.origin(), &ckpt, &pubs, &subs, &pkgs);
            Ok(html_ok(html))
        }
        (&Method::GET, [a]) if a == "health" => {
            let tree_size = state.db.tree_len()?;
            let pkgs = state.db.list_packages(None, None, false)?;
            json_response(
                StatusCode::OK,
                &HealthResponse {
                    status: "ok",
                    tree_size,
                    packages: pkgs.len(),
                },
            )
        }
        (&Method::GET, [v, p, c]) if v == "v1" && p == "publishers" && c == "challenge" => {
            let pub_id = query_param(&req.query, "publisher_id");
            let resp = state.challenges.issue(pub_id.as_deref())?;
            json_response(StatusCode::OK, &resp)
        }
        (&Method::POST, [v, p, r]) if v == "v1" && p == "publishers" && r == "register" => {
            let body: RegisterPublisherRequest = serde_json::from_slice(&req.body)?;
            let (rec, created) =
                verify_and_register_publisher(&state.db, &state.challenges, &body)?;
            let status = if created {
                StatusCode::CREATED
            } else {
                StatusCode::OK
            };
            json_response(status, &rec)
        }
        (&Method::POST, [v, c, i]) if v == "v1" && c == "certs" && i == "issue" => {
            let pki = state.pki.as_deref().ok_or_else(|| {
                HubError::Forbidden("PKI issuing CA is not configured on this hub".to_owned())
            })?;
            let body: IssueCertRequest = serde_json::from_slice(&req.body)?;
            let resp = verify_and_issue_cert(&state.db, pki, &body)?;
            json_response(StatusCode::CREATED, &resp)
        }
        (&Method::POST, [v, c, r]) if v == "v1" && c == "certs" && r == "revoke" => {
            let pki = state.pki.as_deref().ok_or_else(|| {
                HubError::Forbidden("PKI issuing CA is not configured on this hub".to_owned())
            })?;
            let body: RevokeCertRequest = serde_json::from_slice(&req.body)?;
            let resp = verify_and_revoke_cert(&state.db, pki, &body)?;
            json_response(StatusCode::OK, &resp)
        }
        (&Method::GET, [v, p, c]) if v == "v1" && p == "pki" && c == "crl.pem" => {
            let crl = match state.db.get_crl_state()? {
                Some(c) => c,
                None => match state.pki.as_deref() {
                    Some(pki) => pki.ensure_initial_crl(&state.db)?.ok_or_else(|| {
                        HubError::NotFound("no CRL available".to_owned())
                    })?,
                    None => return Err(HubError::NotFound("no CRL available".to_owned())),
                },
            };
            Ok(RouteOutput::Response {
                status: StatusCode::OK,
                content_type: "application/x-pem-file",
                extra_headers: vec![
                    ("ETag".to_owned(), format!("\"{}\"", crl.crl_number)),
                    ("X-Dinopkg-Crl-Number".to_owned(), crl.crl_number.to_string()),
                ],
                body: crl.crl_pem.into_bytes(),
            })
        }
        (&Method::GET, [v, p, c, serial]) if v == "v1" && p == "pki" && c == "certs" => {
            let norm = normalize_serial_hex(serial)?;
            let rec = state
                .db
                .get_x509_cert(&norm)?
                .ok_or_else(|| HubError::NotFound(format!("certificate '{norm}' not found")))?;
            json_response(StatusCode::OK, &rec)
        }
        (&Method::POST, [v, s]) if v == "v1" && s == "submissions" => {
            submissions::handle_submit_package(state, &req.body)
        }
        (&Method::GET, [v, s, id]) if v == "v1" && s == "submissions" => {
            let rec = state
                .db
                .get_submission(id)?
                .ok_or_else(|| HubError::NotFound(format!("submission '{id}' not found")))?;
            json_response(StatusCode::OK, &rec)
        }
        (&Method::GET, [v, s, id, sub]) if v == "v1" && s == "submissions" && sub == "stream" => {
            Ok(RouteOutput::Sse {
                submission_id: id.clone(),
            })
        }
        (&Method::GET, [v, s, id, sub]) if v == "v1" && s == "submissions" && sub == "ws" => {
            let ws_key = req
                .header("sec-websocket-key")
                .ok_or_else(|| HubError::BadRequest("missing Sec-WebSocket-Key header".to_owned()))?
                .to_owned();
            Ok(RouteOutput::WebSocket {
                submission_id: id.clone(),
                ws_key,
            })
        }
        (&Method::GET, [v, p]) if v == "v1" && p == "packages" => {
            let name = query_param(&req.query, "name");
            let arch = query_param(&req.query, "arch");
            let include_yanked = query_param(&req.query, "include_yanked")
                .is_some_and(|val| val == "1" || val.eq_ignore_ascii_case("true"));
            let packages =
                state
                    .db
                    .list_packages(name.as_deref(), arch.as_deref(), include_yanked)?;
            json_response(StatusCode::OK, &PackageListResponse { packages })
        }
        (&Method::GET, [v, p, name, version, arch_seg]) if v == "v1" && p == "packages" => {
            if let Some(arch) = arch_seg.strip_suffix(".dpk") {
                let rec = state
                    .db
                    .get_package(name, version, arch)?
                    .ok_or_else(|| {
                        HubError::NotFound(format!("package '{name}@{version}:{arch}' not found"))
                    })?;
                if rec.yanked {
                    return Err(HubError::Gone(format!(
                        "package '{name}@{version}:{arch}' has been yanked"
                    )));
                }
                let bytes = fs::read(&rec.dpk_path)?;
                let _ = state.db.record_download(
                    "dpk",
                    &rec.name,
                    &rec.version,
                    &rec.arch,
                    &rec.dpk_blake3,
                    bytes.len() as u64,
                );
                Ok(RouteOutput::Response {
                    status: StatusCode::OK,
                    content_type: "application/octet-stream",
                    extra_headers: vec![
                        ("ETag".to_owned(), format!("\"{}\"", rec.dpk_blake3)),
                        ("X-Dinopkg-Blake3".to_owned(), rec.dpk_blake3),
                        ("X-Dinopkg-Log-Index".to_owned(), rec.log_index.to_string()),
                    ],
                    body: bytes,
                })
            } else {
                let rec = state
                    .db
                    .get_package(name, version, arch_seg)?
                    .ok_or_else(|| {
                        HubError::NotFound(format!(
                            "package '{name}@{version}:{arch_seg}' not found"
                        ))
                    })?;
                json_response(StatusCode::OK, &rec)
            }
        }
        (&Method::GET, [v, d, from_ref, to_ref]) if v == "v1" && d == "deltas" => {
            let rec = state
                .db
                .get_delta(from_ref, to_ref)?
                .ok_or_else(|| {
                    HubError::NotFound(format!("delta '{from_ref}' -> '{to_ref}' not found"))
                })?;
            let bytes = fs::read(&rec.delta_path)?;
            let _ = state.db.record_download(
                "delta",
                &rec.package_name,
                &rec.to_version,
                &rec.arch,
                &rec.delta_blake3,
                bytes.len() as u64,
            );
            Ok(RouteOutput::Response {
                status: StatusCode::OK,
                content_type: "application/octet-stream",
                extra_headers: vec![
                    ("ETag".to_owned(), format!("\"{}\"", rec.delta_blake3)),
                    ("X-Dinopkg-Delta-Blake3".to_owned(), rec.delta_blake3),
                ],
                body: bytes,
            })
        }
        (&Method::GET, [v, l, c]) if v == "v1" && l == "log" && c == "checkpoint" => {
            let resp = state.db.current_checkpoint()?;
            json_response(StatusCode::OK, &resp)
        }
        (&Method::GET, [v, l, p, idx_str]) if v == "v1" && l == "log" && p == "proof" => {
            let leaf_index: u64 = idx_str.parse().map_err(|_| {
                HubError::BadRequest(format!("invalid Merkle leaf index '{idx_str}'"))
            })?;
            let from_size = match query_param(&req.query, "from_size") {
                Some(s) => Some(s.parse::<u64>().map_err(|_| {
                    HubError::BadRequest(format!("invalid from_size '{s}'"))
                })?),
                None => None,
            };
            let resp = state.db.merkle_proof_for_index(leaf_index, from_size)?;
            json_response(StatusCode::OK, &resp)
        }
        _ => Err(HubError::NotFound(format!(
            "no route for {} {}",
            req.method, req.path
        ))),
    }
}

