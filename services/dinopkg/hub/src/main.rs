use std::env;
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

use dinopkg_core::{SigningKey, generate_keypair, key_id_from_pubkey};
use dinopkg_hub::{
    HubConfig, HubPki, HubState, PipelineDispatcher, RegistryDb, VerificationPipeline,
    VerifierConfig, serve_listener,
};
use tokio::net::TcpListener;

fn build_state(
    db: RegistryDb,
    signing_key: SigningKey,
    key_id: &str,
    origin: &str,
    pki_opt: Option<HubPki>,
) -> dinopkg_hub::Result<HubState<PipelineDispatcher>> {
    let verifier_cfg = VerifierConfig {
        registry_key_id: key_id.to_owned(),
        registry_origin: origin.to_owned(),
        ..VerifierConfig::default()
    };
    let pipeline = VerificationPipeline::new(verifier_cfg, signing_key);
    let dispatcher = PipelineDispatcher::with_db(pipeline, db.clone())?;
    match pki_opt {
        Some(pki) => HubState::with_pki(db, dispatcher, pki),
        None => Ok(HubState::new(db, dispatcher)),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut cfg = HubConfig::default();
    let mut args = env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--listen" => {
                let val = args.next().ok_or("missing value for --listen")?;
                cfg.listen_addr = val.parse::<SocketAddr>()?;
            }
            "--data-dir" => {
                let val = args.next().ok_or("missing value for --data-dir")?;
                cfg.data_dir = PathBuf::from(val);
            }
            "--origin" => {
                cfg.origin = args.next().ok_or("missing value for --origin")?;
            }
            "--max-body-bytes" => {
                let val = args.next().ok_or("missing value for --max-body-bytes")?;
                cfg.max_body_bytes = val.parse()?;
            }
            "--pki-dir" => {
                let val = args.next().ok_or("missing value for --pki-dir")?;
                cfg.pki_dir = Some(PathBuf::from(val));
            }
            other => {
                return Err(format!("unknown argument '{other}'").into());
            }
        }
    }

    fs::create_dir_all(&cfg.data_dir)?;
    let signing_key = load_or_create_registry_key(&cfg.data_dir.join("registry.key"))?;
    let pubkey_bytes = signing_key.verifying_key().to_bytes();
    let key_id = key_id_from_pubkey(&pubkey_bytes);

    let db = RegistryDb::open(&cfg.data_dir, &cfg.origin, signing_key.clone())?;
    let pki_opt = match &cfg.pki_dir {
        Some(dir) => Some(HubPki::load_from_dir(dir)?),
        None => HubPki::from_env_or_default()?,
    };
    let state = build_state(db, signing_key, &key_id, &cfg.origin, pki_opt)?;

    let listener = TcpListener::bind(cfg.listen_addr).await?;
    let actual_addr = listener.local_addr()?;
    eprintln!(
        "dinopkg-hub listening on http://{actual_addr} (origin={}, key_id={key_id}, pki={}, verifier=6-gate)",
        cfg.origin,
        state.pki.is_some()
    );
    serve_listener(listener, state, cfg.max_body_bytes).await?;
    Ok(())
}

fn load_or_create_registry_key(path: &Path) -> Result<SigningKey, Box<dyn std::error::Error>> {
    if path.exists() {
        let hex_str = fs::read_to_string(path)?;
        let raw = hex::decode(hex_str.trim())?;
        let arr: [u8; 32] = raw
            .try_into()
            .map_err(|_| "registry.key must contain 32-byte Ed25519 seed")?;
        return Ok(SigningKey::from_bytes(&arr));
    }

    let (sk, _) = generate_keypair()?;
    let encoded = hex::encode(sk.to_bytes());
    fs::write(path, encoded)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(sk)
}
