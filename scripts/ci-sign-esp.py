#!/usr/bin/env python3
"""Stage-time CI signing helper for DinoForgeOS ESP, SysConfig, and core daemons.

Signs staged artifacts via the locked `dinoci` SSH signing oracle before release
packaging:
  - Tier-0 (`1.3.6.1.4.1.61337.1.0`): embeds `DFSIG01\\0` trailer into
    `EFI/DINOFORGE/KERNEL.ELF`, writes detached `EFI/DINOFORGE/KERNEL.SIG`,
    signs `EFI/DINOFORGE/STAGE1.BIN` -> `EFI/DINOFORGE/STAGE1.BIN.sig` when
    present, and signs optional flat boot payloads (`payload.bin`).
  - Tier-1 (`1.3.6.1.4.1.61337.1.1`): attaches `DFSPKI1\\0` trailer onto
    `SYSCONFIG.BIN` (if present in ESP or rootfs).
  - Tier-2 (`1.3.6.1.4.1.61337.1.2`): writes detached `.sig` signatures for
    staged core daemons (e.g. `rootfs/services/*`) when present.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Sequence

DINO_SIG_HEADER_MAGIC = b"DFSIG01\x00"
DINO_SIG_END_MAGIC = b"DFSIGEND"
DINO_SIG_VERSION = 1
DINO_SIG_HEADER_LEN = 40
DINO_SIG_FOOTER_LEN = 16
DINO_SIG_FLAG_TIER0_CA_SIGNER = 1 << 0

SYSCONFIG_BLOB_LEN = 384
SYSCONFIG_PKI_MAGIC = b"DFSPKI1\x00"
SYSCONFIG_PKI_SCHEMA = "dinoforge.sysconfig.pki.v1"

TIER_OIDS = {
    0: "1.3.6.1.4.1.61337.1.0",
    1: "1.3.6.1.4.1.61337.1.1",
    2: "1.3.6.1.4.1.61337.1.2",
    3: "1.3.6.1.4.1.61337.1.3",
    4: "1.3.6.1.4.1.61337.1.4",
}

PRIVATE_KEY_MARKER = "PRIVATE " + "KEY"
PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s+.*?\s+-----END CERTIFICATE-----\n?",
    re.DOTALL,
)


class SigningError(RuntimeError):
    """Raised on PKI policy, oracle, format, or signature failures."""


def _reject_private_keys(blob: bytes, label: str) -> None:
    text = blob.decode("utf-8", errors="ignore")
    if PRIVATE_KEY_MARKER in text:
        raise SigningError(f"SECURITY VIOLATION: {label} contains private key material")


def split_pem_certs(pem_text: str) -> list[bytes]:
    """Splits concatenated PEM X.509 certificates into normalized blocks."""
    _reject_private_keys(pem_text.encode("utf-8"), "certificate chain")
    blocks = []
    for match in PEM_CERT_RE.finditer(pem_text):
        blk = match.group(0).strip() + "\n"
        blocks.append(blk.encode("utf-8"))
    if not blocks:
        raise SigningError("certificate bundle contains no PEM CERTIFICATE blocks")
    return blocks


def strip_dfsig_trailer(image: bytes) -> tuple[bytes, bytes | None]:
    """Strips an existing `DFSIG01\\0`..`DFSIGEND` trailer from a kernel image."""
    min_len = DINO_SIG_HEADER_LEN + DINO_SIG_FOOTER_LEN
    if len(image) >= min_len and image[-8:] == DINO_SIG_END_MAGIC:
        total_len = struct.unpack_from("<Q", image, len(image) - DINO_SIG_FOOTER_LEN)[0]
        if min_len <= total_len <= len(image):
            split_at = len(image) - total_len
            if image[split_at : split_at + 8] == DINO_SIG_HEADER_MAGIC:
                return image[:split_at], image[split_at:]
    return image, None


def encode_dfsig_envelope(
    payload_len: int,
    signer_cert_bytes: bytes,
    chain_bytes: bytes,
    sig_der: bytes,
    is_tier0_ca_signer: bool = True,
) -> bytes:
    """Encodes the binary `.dinoforge.sig` / `KERNEL.SIG` envelope."""
    total_len = (
        DINO_SIG_HEADER_LEN
        + len(signer_cert_bytes)
        + len(chain_bytes)
        + len(sig_der)
        + DINO_SIG_FOOTER_LEN
    )
    flags = DINO_SIG_FLAG_TIER0_CA_SIGNER if is_tier0_ca_signer else 0
    header = struct.pack(
        "<8sIIQIIII",
        DINO_SIG_HEADER_MAGIC,
        DINO_SIG_VERSION,
        0,  # PkiTier::Tier0Kernel = 0
        payload_len,
        len(signer_cert_bytes),
        len(chain_bytes),
        len(sig_der),
        flags,
    )
    footer = struct.pack("<Q8s", total_len, DINO_SIG_END_MAGIC)
    return header + signer_cert_bytes + chain_bytes + sig_der + footer


def strip_dfspki_trailer(raw: bytes) -> tuple[bytes, bytes | None]:
    """Extracts the 384-byte `SysConfigBlob` and optional `DFSPKI1\\0` trailer."""
    if len(raw) < SYSCONFIG_BLOB_LEN:
        raise SigningError(f"SYSCONFIG.BIN truncated ({len(raw)} < {SYSCONFIG_BLOB_LEN} bytes)")
    blob = raw[:SYSCONFIG_BLOB_LEN]
    if len(raw) == SYSCONFIG_BLOB_LEN:
        return blob, None
    if len(raw) < SYSCONFIG_BLOB_LEN + 16 or raw[SYSCONFIG_BLOB_LEN : SYSCONFIG_BLOB_LEN + 8] != SYSCONFIG_PKI_MAGIC:
        raise SigningError("SYSCONFIG.BIN has corrupt trailing bytes / missing DFSPKI1 magic")
    json_len = struct.unpack_from("<I", raw, SYSCONFIG_BLOB_LEN + 8)[0]
    if SYSCONFIG_BLOB_LEN + 16 + json_len != len(raw):
        raise SigningError("SYSCONFIG.BIN DFSPKI1 trailer length mismatch")
    return blob, raw[SYSCONFIG_BLOB_LEN:]


def encode_sysconfig_dfspki_container(blob_384: bytes, bundle: dict) -> bytes:
    """Encodes `[384B SysConfigBlob] || [DFSPKI1\\0] || [len u32 LE] || [0 u32 LE] || [JSON]`."""
    if len(blob_384) != SYSCONFIG_BLOB_LEN:
        raise SigningError(f"expected {SYSCONFIG_BLOB_LEN}-byte SysConfigBlob, got {len(blob_384)}")
    json_bytes = json.dumps(bundle, separators=(",", ":")).encode("utf-8")
    return blob_384 + SYSCONFIG_PKI_MAGIC + struct.pack("<II", len(json_bytes), 0) + json_bytes


def verify_openssl_tier_sig(
    payload: bytes,
    signer_cert_bytes: bytes,
    sig_der: bytes,
    root_ca_path: Path,
    expected_tier: int,
    require_code_signing: bool = True,
) -> bool:
    """Verifies certificate chain, tier OID isolation, EKU, and ECDSA-SHA384 signature.

    Returns True when the signer certificate is a CA (`CA:TRUE`).
    """
    _reject_private_keys(signer_cert_bytes, "signer certificate")
    if expected_tier not in (0, 1, 2):
        raise SigningError(f"unsupported signing tier {expected_tier}")

    with tempfile.TemporaryDirectory(prefix="df_verify_") as td:
        tmp = Path(td)
        cert_path = tmp / "signer.crt"
        pub_path = tmp / "signer.pub"
        sig_path = tmp / "payload.sig"
        payload_path = tmp / "payload.bin"

        cert_path.write_bytes(signer_cert_bytes)
        sig_path.write_bytes(sig_der)
        payload_path.write_bytes(payload)

        inform = "DER" if signer_cert_bytes[:1] == b"\x30" else "PEM"

        if inform == "PEM":
            v = subprocess.run(
                ["openssl", "verify", "-CAfile", str(root_ca_path), str(cert_path)],
                capture_output=True,
                text=True,
                check=False,
            )
            if v.returncode != 0:
                raise SigningError(f"openssl verify failed against {root_ca_path}: {v.stderr.strip()}")

        x509_txt = subprocess.run(
            ["openssl", "x509", "-inform", inform, "-in", str(cert_path), "-noout", "-text"],
            capture_output=True,
            text=True,
            check=False,
        )
        if x509_txt.returncode != 0:
            raise SigningError(f"openssl x509 inspect failed: {x509_txt.stderr.strip()}")
        cert_info = x509_txt.stdout

        expected_oid = TIER_OIDS[expected_tier]
        if expected_oid not in cert_info:
            raise SigningError(f"signer cert missing required Tier-{expected_tier} OID {expected_oid}")
        for other_tier, other_oid in TIER_OIDS.items():
            if other_tier != expected_tier and other_oid in cert_info:
                raise SigningError(
                    f"signer cert violates tier isolation: carries forbidden Tier-{other_tier} OID {other_oid}"
                )
        if require_code_signing and "Code Signing" not in cert_info:
            raise SigningError("signer certificate missing id-kp-codeSigning EKU")

        pub = subprocess.run(
            ["openssl", "x509", "-inform", inform, "-in", str(cert_path), "-pubkey", "-noout"],
            capture_output=True,
            check=False,
        )
        if pub.returncode != 0:
            raise SigningError(f"openssl x509 -pubkey failed: {pub.stderr.decode(errors='ignore').strip()}")
        pub_path.write_bytes(pub.stdout)

        dgst = subprocess.run(
            [
                "openssl",
                "dgst",
                "-sha384",
                "-verify",
                str(pub_path),
                "-signature",
                str(sig_path),
                str(payload_path),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        if dgst.returncode != 0:
            raise SigningError(f"ECDSA-SHA384 signature verification failed: {dgst.stderr.strip()}")

        return "CA:TRUE" in cert_info


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def invoke_oracle(
    *,
    tier: int,
    tag: str,
    repo: str,
    run_id: str,
    digests: Sequence[tuple[str, str]],
    ssh_host: str | None = None,
    ssh_key_path: Path | None = None,
    known_hosts_path: Path | None = None,
    oracle_cmd: Sequence[str] | None = None,
) -> dict:
    """Sends a JSON SignRequest to `dinopkg-sign-oracle` over SSH (or test `--oracle-cmd`)."""
    req = {
        "tag": tag,
        "repo": repo,
        "run_id": run_id,
        "tier": tier,
        "digests": [{"file": name, "sha384": digest} for name, digest in digests],
    }
    stdin_bytes = json.dumps(req).encode("utf-8")

    if oracle_cmd:
        cmd = list(oracle_cmd)
    else:
        if not ssh_host or not ssh_key_path or not known_hosts_path:
            raise SigningError("missing SSH oracle connection parameters")
        cmd = [
            "ssh",
            "-i",
            str(ssh_key_path),
            "-o",
            "BatchMode=yes",
            "-o",
            f"UserKnownHostsFile={known_hosts_path}",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "IdentitiesOnly=yes",
            f"dinoci@{ssh_host}",
        ]

    proc = subprocess.run(cmd, input=stdin_bytes, capture_output=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise SigningError(f"signing oracle exited with status {proc.returncode}: {err}")

    try:
        resp = json.loads(proc.stdout.decode("utf-8"))
    except Exception as exc:
        raise SigningError(f"signing oracle returned invalid JSON: {exc}") from exc

    if resp.get("tier") != tier:
        raise SigningError(f"oracle response tier={resp.get('tier')} != expected tier={tier}")
    expected_oid = TIER_OIDS[tier]
    if resp.get("policy_oid") != expected_oid:
        raise SigningError(
            f"oracle response policy_oid={resp.get('policy_oid')} != expected {expected_oid}"
        )
    return resp


def _resolve_cert_and_chain(resp: dict, fallback_cert_path: Path | None, root_ca_path: Path) -> tuple[bytes, bytes]:
    chain_pem = resp.get("cert_chain_pem", "")
    if chain_pem.strip():
        blocks = split_pem_certs(chain_pem)
        signer_cert = blocks[0]
        chain = b"".join(blocks[1:]) if len(blocks) > 1 else root_ca_path.read_bytes()
        _reject_private_keys(chain, "root/chain cert")
        return signer_cert, chain
    if fallback_cert_path and fallback_cert_path.is_file():
        signer_cert = fallback_cert_path.read_bytes()
        chain = root_ca_path.read_bytes()
        _reject_private_keys(signer_cert, str(fallback_cert_path))
        _reject_private_keys(chain, str(root_ca_path))
        return signer_cert, chain
    raise SigningError("oracle response did not provide cert_chain_pem and no fallback tier cert exists")


def sign_esp_artifacts(
    *,
    esp_dir: Path,
    root_ca_path: Path,
    tier0_cert_path: Path | None,
    tier1_cert_path: Path | None,
    tier2_cert_path: Path | None,
    rootfs_dir: Path | None,
    payload_paths: Sequence[Path] = (),
    tag: str,
    repo: str,
    run_id: str,
    ssh_host: str | None = None,
    ssh_key_path: Path | None = None,
    known_hosts_path: Path | None = None,
    oracle_cmd: Sequence[str] | None = None,
) -> dict[str, list[str]]:
    """Signs ESP KERNEL.ELF (+ writes KERNEL.SIG), optional STAGE1.BIN & payload.bin, SYSCONFIG.BIN, and core daemons."""
    summary: dict[str, list[str]] = {"tier0": [], "tier1": [], "tier2": []}

    kernel_path = esp_dir / "EFI" / "DINOFORGE" / "KERNEL.ELF"
    if not kernel_path.is_file():
        raise SigningError(f"missing staged kernel ELF at {kernel_path}")

    # 1. Tier-0: KERNEL.ELF attached DFSIG01 trailer + detached KERNEL.SIG (+ optional STAGE1.BIN & payload.bin)
    raw_kernel = kernel_path.read_bytes()
    payload, _ = strip_dfsig_trailer(raw_kernel)
    k_sha = sha384_hex(payload)

    tier0_digests: list[tuple[str, str]] = [("KERNEL.ELF", k_sha)]
    validated_payloads: list[tuple[Path, bytes]] = []
    flat_tier0_candidates: list[Path] = []
    stage1_path = esp_dir / "EFI" / "DINOFORGE" / "STAGE1.BIN"
    if stage1_path.is_file():
        flat_tier0_candidates.append(stage1_path)
    seen_resolved = {p.resolve() for p in flat_tier0_candidates}
    for p_path in payload_paths:
        if not p_path.is_file():
            continue
        resolved = p_path.resolve()
        if resolved not in seen_resolved:
            seen_resolved.add(resolved)
            flat_tier0_candidates.append(p_path)

    for p_path in flat_tier0_candidates:
        p_bytes = p_path.read_bytes()
        if not p_bytes or p_bytes[:4] == b"\x7fELF" or p_bytes[:2] == b"MZ":
            raise SigningError(f"invalid flat boot payload at {p_path} (empty or ELF/MZ header)")
        tier0_digests.append((p_path.name, sha384_hex(p_bytes)))
        validated_payloads.append((p_path, p_bytes))

    resp0 = invoke_oracle(
        tier=0,
        tag=tag,
        repo=repo,
        run_id=run_id,
        digests=tier0_digests,
        ssh_host=ssh_host,
        ssh_key_path=ssh_key_path,
        known_hosts_path=known_hosts_path,
        oracle_cmd=oracle_cmd,
    )
    sigs0 = {s["file"]: s for s in resp0.get("signatures", [])}
    if "KERNEL.ELF" not in sigs0:
        raise SigningError("oracle response missing signature for KERNEL.ELF")
    sig0_der = base64.b64decode(sigs0["KERNEL.ELF"]["signature_b64"], validate=True)
    signer0, chain0 = _resolve_cert_and_chain(resp0, tier0_cert_path, root_ca_path)
    is_ca0 = verify_openssl_tier_sig(payload, signer0, sig0_der, root_ca_path, expected_tier=0)

    envelope0 = encode_dfsig_envelope(len(payload), signer0, chain0, sig0_der, is_tier0_ca_signer=is_ca0)
    kernel_path.write_bytes(payload + envelope0)
    kernel_sig_path = esp_dir / "EFI" / "DINOFORGE" / "KERNEL.SIG"
    kernel_sig_path.write_bytes(envelope0)
    summary["tier0"].extend([str(kernel_path), str(kernel_sig_path)])

    for p_path, p_bytes in validated_payloads:
        if p_path.name not in sigs0:
            raise SigningError(f"oracle response missing Tier-0 signature for {p_path.name}")
        p_sig_der = base64.b64decode(sigs0[p_path.name]["signature_b64"], validate=True)
        verify_openssl_tier_sig(p_bytes, signer0, p_sig_der, root_ca_path, expected_tier=0)
        p_sig_path = p_path.with_name(f"{p_path.name}.sig")
        p_sig_path.write_bytes(p_sig_der)
        summary["tier0"].append(str(p_sig_path))

    # 2. Tier-1: SYSCONFIG.BIN DFSPKI1 container (if present in ESP or rootfs)
    sysconfig_candidates = [esp_dir / "EFI" / "DINOFORGE" / "SYSCONFIG.BIN"]
    if rootfs_dir is not None:
        sysconfig_candidates.append(rootfs_dir / "etc" / "dinoforge" / "sysconfig.bin")
    for syscfg_path in sysconfig_candidates:
        if not syscfg_path.is_file():
            continue
        blob_384, _ = strip_dfspki_trailer(syscfg_path.read_bytes())
        b_sha = sha384_hex(blob_384)
        resp1 = invoke_oracle(
            tier=1,
            tag=tag,
            repo=repo,
            run_id=run_id,
            digests=[("sysconfig.bin", b_sha)],
            ssh_host=ssh_host,
            ssh_key_path=ssh_key_path,
            known_hosts_path=known_hosts_path,
            oracle_cmd=oracle_cmd,
        )
        sigs1 = {s["file"]: s for s in resp1.get("signatures", [])}
        if "sysconfig.bin" not in sigs1:
            raise SigningError("oracle response missing signature for sysconfig.bin")
        sig1_b64 = sigs1["sysconfig.bin"]["signature_b64"].strip()
        sig1_der = base64.b64decode(sig1_b64, validate=True)
        signer1, chain1 = _resolve_cert_and_chain(resp1, tier1_cert_path, root_ca_path)
        verify_openssl_tier_sig(blob_384, signer1, sig1_der, root_ca_path, expected_tier=1)
        bundle = {
            "schema": SYSCONFIG_PKI_SCHEMA,
            "tier": 1,
            "policy_oid": TIER_OIDS[1],
            "blob_sha384": b_sha,
            "signature_der_b64": sig1_b64,
            "cert_chain_pem": (signer1 + chain1).decode("utf-8"),
            "merkle_log_index": resp1.get("merkle_log_index", 0),
        }
        if resp1.get("leaf_hash"):
            bundle["leaf_hash"] = resp1["leaf_hash"]
        syscfg_path.write_bytes(encode_sysconfig_dfspki_container(blob_384, bundle))
        summary["tier1"].append(str(syscfg_path))

    # 3. Tier-2: staged core daemons (e.g. rootfs/services/{userd,sessiond,serviced})
    daemon_files: list[Path] = []
    for svc_dir in [
        esp_dir / "EFI" / "DINOFORGE" / "SERVICES",
        rootfs_dir / "services" if rootfs_dir is not None else None,
    ]:
        if svc_dir is not None and svc_dir.is_dir():
            for entry in sorted(svc_dir.iterdir()):
                if entry.is_file() and not entry.name.endswith((".sig", ".crt", ".json", ".toml")):
                    daemon_files.append(entry)

    if daemon_files:
        digests2 = [(f.name, sha384_hex(f.read_bytes())) for f in daemon_files]
        resp2 = invoke_oracle(
            tier=2,
            tag=tag,
            repo=repo,
            run_id=run_id,
            digests=digests2,
            ssh_host=ssh_host,
            ssh_key_path=ssh_key_path,
            known_hosts_path=known_hosts_path,
            oracle_cmd=oracle_cmd,
        )
        sigs2 = {s["file"]: s for s in resp2.get("signatures", [])}
        signer2, _ = _resolve_cert_and_chain(resp2, tier2_cert_path, root_ca_path)
        for daemon_path in daemon_files:
            if daemon_path.name not in sigs2:
                raise SigningError(f"oracle response missing Tier-2 signature for {daemon_path.name}")
            sig2_der = base64.b64decode(sigs2[daemon_path.name]["signature_b64"], validate=True)
            verify_openssl_tier_sig(
                daemon_path.read_bytes(), signer2, sig2_der, root_ca_path, expected_tier=2
            )
            sig_out = daemon_path.with_name(f"{daemon_path.name}.sig")
            sig_out.write_bytes(sig2_der)
            summary["tier2"].append(str(sig_out))

    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sign staged DinoForgeOS ESP & service artifacts")
    parser.add_argument("--esp", required=True, type=Path, help="Staged ESP directory")
    parser.add_argument("--rootfs", type=Path, default=None, help="Optional staged rootfs directory")
    parser.add_argument("--payload", type=Path, action="append", default=[], help="Optional flat boot payload (e.g. payload.bin) to Tier-0 sign")
    parser.add_argument("--root-ca", type=Path, default=Path("config/certs/dinoforge-root-ca.crt"))
    parser.add_argument("--tier0-cert", type=Path, default=Path("config/certs/dinoforge-tier0-kernel-ca.crt"))
    parser.add_argument("--tier1-cert", type=Path, default=Path("config/certs/dinoforge-tier1-driver-ca.crt"))
    parser.add_argument("--tier2-cert", type=Path, default=Path("config/certs/dinoforge-tier2-system-ca.crt"))
    parser.add_argument("--tag", default=os.environ.get("RELEASE_TAG", "dev"))
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "Geramy/DinoForgeOS"))
    parser.add_argument("--run-id", default=os.environ.get("GITHUB_RUN_ID", "0"))
    parser.add_argument("--require-signing", action="store_true", help="Fail if SSH oracle secrets are absent")
    parser.add_argument("--oracle-cmd", nargs="+", default=None, help=argparse.SUPPRESS)
    args = parser.parse_args(argv)

    require_signing = args.require_signing or os.environ.get("DINOFORGE_REQUIRE_SIGNING") == "1"
    ssh_key = os.environ.get("DINOFORGE_CI_SIGNER_SSH_KEY", "").strip()
    ssh_host = os.environ.get("DINOFORGE_SIGNER_HOST", "").strip()
    known_hosts = os.environ.get("DINOFORGE_SIGNER_KNOWN_HOSTS", "").strip()

    if args.oracle_cmd is None:
        has_any = any((ssh_key, ssh_host, known_hosts))
        has_all = all((ssh_key, ssh_host, known_hosts))
        if not has_all:
            if require_signing or has_any:
                print(
                    "::error::Remote CI signing required (DINOFORGE_CI_SIGNER_SSH_KEY / "
                    "DINOFORGE_SIGNER_HOST / DINOFORGE_SIGNER_KNOWN_HOSTS missing or incomplete).",
                    file=sys.stderr,
                )
                return 1
            print("[pki] Skipping in-ESP oracle signing (SSH signing secrets not configured).")
            return 0

    with tempfile.TemporaryDirectory(prefix="df_ci_ssh_") as td:
        tmp = Path(td)
        ssh_key_path = None
        known_hosts_path = None
        if args.oracle_cmd is None:
            os.chmod(tmp, 0o700)
            ssh_key_path = tmp / "id_ci_signer"
            known_hosts_path = tmp / "known_hosts"
            ssh_key_path.write_text(ssh_key + "\n", encoding="utf-8")
            known_hosts_path.write_text(known_hosts + "\n", encoding="utf-8")
            os.chmod(ssh_key_path, 0o600)
            os.chmod(known_hosts_path, 0o600)

        try:
            summary = sign_esp_artifacts(
                esp_dir=args.esp,
                root_ca_path=args.root_ca,
                tier0_cert_path=args.tier0_cert,
                tier1_cert_path=args.tier1_cert,
                tier2_cert_path=args.tier2_cert,
                rootfs_dir=args.rootfs,
                payload_paths=args.payload,
                tag=args.tag,
                repo=args.repo,
                run_id=str(args.run_id),
                ssh_host=ssh_host or None,
                ssh_key_path=ssh_key_path,
                known_hosts_path=known_hosts_path,
                oracle_cmd=args.oracle_cmd,
            )
        except SigningError as exc:
            print(f"::error::In-ESP signing failed: {exc}", file=sys.stderr)
            return 1

    print(
        f"[pki] Signed ESP artifacts: tier0={len(summary['tier0'])}, "
        f"tier1={len(summary['tier1'])}, tier2={len(summary['tier2'])}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
