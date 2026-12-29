use std::sync::Arc;

use http::StatusCode;

use crate::auth::{
    AcceptedSubmissionResponse, SubmitPackageRequest, verify_submission_intake,
};
use crate::error::Result;
use crate::stream::HubGateSink;
use crate::verifier::{SubmissionInput, SubmissionPayload, VerificationDispatcher};
use super::{HubState, RouteOutput, http_codec::json_response};

pub(super) fn handle_submit_package<D: VerificationDispatcher>(
    state: &HubState<D>,
    raw_body: &[u8],
) -> Result<RouteOutput> {
            let body: SubmitPackageRequest = serde_json::from_slice(raw_body)?;
            let intake = verify_submission_intake(&state.db, state.pki.as_deref(), body)?;
            let submission_id = intake.submission_id.clone();

            let sink = HubGateSink::new(
                submission_id.clone(),
                state.db.clone(),
                state.broker.clone(),
            );

            let prior = state
                .db
                .get_latest_prior_package(&intake.package_name, &intake.arch)?;
            let (prior_dpk, prior_version) = match prior {
                Some((rec, bytes)) => (Some(bytes), semver::Version::parse(&rec.version).ok()),
                None => (None, None),
            };

            let fallback_dpk = match &intake.payload {
                SubmissionPayload::DpkBytes(b) => Some(b.clone()),
                SubmissionPayload::SourceBundle { .. } => None,
            };

            let pubkey_copy = intake.publisher_pubkey;
            let pubsig_copy = intake.publisher_signature;
            let package_envelope_copy = intake.package_envelope.clone();

            let input = SubmissionInput {
                submission_id: submission_id.clone(),
                package_name: intake.package_name,
                version: intake.version,
                arch: intake.arch,
                publisher_id: intake.publisher_id,
                payload: intake.payload,
                publisher_pubkey: intake.publisher_pubkey,
                publisher_signature: intake.publisher_signature,
                package_envelope: intake.package_envelope,
                nonce: intake.nonce,
                timestamp_ms: intake.timestamp_ms,
                prior_dpk,
                prior_version,
                output_dir: None,
            };

            let dispatcher = Arc::clone(&state.dispatcher);
            let db = state.db.clone();
            let broker = state.broker.clone();
            let sub_id_task = submission_id.clone();

            tokio::spawn(async move {
                let join_res =
                    tokio::task::spawn_blocking(move || dispatcher.verify(input, &sink)).await;

                match join_res {
                    Ok(Ok(outcome)) => {
                        if outcome.accepted {
                            let dpk_opt = outcome.dpk_bytes.or(fallback_dpk);
                            let Some(dpk_bytes) = dpk_opt else {
                                let _ = db.finalize_submission_failed(
                                    &sub_id_task,
                                    "verifier accepted submission without .dpk payload",
                                );
                                broker.publish_terminal(&sub_id_task, "failed");
                                return;
                            };
                            let final_env = outcome.signed_envelope.or(package_envelope_copy);
                            match db.publish_verified_package(
                                &sub_id_task,
                                &dpk_bytes,
                                final_env,
                                &pubkey_copy,
                                &pubsig_copy,
                                outcome.delta_bytes,
                                &outcome.diagnostics,
                            ) {
                                Ok(_) => broker.publish_terminal(&sub_id_task, "accepted"),
                                Err(err) => {
                                    let _ = db.finalize_submission_failed(
                                        &sub_id_task,
                                        &err.to_string(),
                                    );
                                    broker.publish_terminal(&sub_id_task, "failed");
                                }
                            }
                        } else {
                            let _ = db.finalize_submission_rejected(
                                &sub_id_task,
                                outcome.final_gate,
                                &outcome.diagnostics,
                                None,
                            );
                            broker.publish_terminal(&sub_id_task, "rejected");
                        }
                    }
                    Ok(Err(err_msg)) => {
                        let _ = db.finalize_submission_failed(&sub_id_task, &err_msg);
                        broker.publish_terminal(&sub_id_task, "failed");
                    }
                    Err(join_err) => {
                        let _ = db.finalize_submission_failed(
                            &sub_id_task,
                            &format!("verification task panicked: {join_err}"),
                        );
                        broker.publish_terminal(&sub_id_task, "failed");
                    }
                }
            });

            json_response(
                StatusCode::ACCEPTED,
                &AcceptedSubmissionResponse {
                    status: "queued".to_owned(),
                    stream_url: format!("/v1/submissions/{submission_id}/stream"),
                    ws_url: format!("/v1/submissions/{submission_id}/ws"),
                    status_url: format!("/v1/submissions/{submission_id}"),
                    submission_id,
                },
            )
}
