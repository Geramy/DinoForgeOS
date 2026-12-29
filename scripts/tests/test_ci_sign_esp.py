#!/usr/bin/env python3
"""Offline unit & integration tests for scripts/ci-sign-esp.py."""

from __future__ import annotations

import base64
import hashlib
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPT_PATH = REPO_ROOT / "scripts" / "ci-sign-esp.py"


def load_module():
    spec = importlib.util.spec_from_file_location("ci_sign_esp", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def run_openssl(args: list[str], cwd: Path) -> bytes:
    proc = subprocess.run(
        ["openssl", *args],
        cwd=cwd,
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"openssl {' '.join(args)} failed:\n{proc.stderr.decode(errors='replace')}"
        )
    return proc.stdout


def create_ephemeral_pki(tmp: Path) -> dict[str, Path]:
    (tmp / "root.ext").write_text(
        "basicConstraints = critical, CA:TRUE, pathlen:1\n"
        "keyUsage = critical, keyCertSign, cRLSign\n",
        encoding="utf-8",
    )
    run_openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", "root.key"], tmp)
    run_openssl(
        ["req", "-new", "-sha384", "-key", "root.key", "-subj", "/O=DinoForgeOS/CN=DinoForgeOS Root CA", "-out", "root.csr"],
        tmp,
    )
    run_openssl(
        ["x509", "-req", "-sha384", "-in", "root.csr", "-signkey", "root.key", "-set_serial", "0x01", "-days", "30", "-extfile", "root.ext", "-out", "root.crt"],
        tmp,
    )

    tiers = {
        "tier0": ("1.3.6.1.4.1.61337.1.0", "codeSigning", "DinoForgeOS Tier-0 Kernel CA", "0x10"),
        "tier1": ("1.3.6.1.4.1.61337.1.1", "codeSigning", "DinoForgeOS Tier-1 Driver CA", "0x11"),
        "tier2": ("1.3.6.1.4.1.61337.1.2", "codeSigning", "DinoForgeOS Tier-2 System CA", "0x12"),
        "tier4": ("1.3.6.1.4.1.61337.1.4", "serverAuth", "DinoForgeOS Tier-4 TLS CA", "0x14"),
    }
    paths = {"root_crt": tmp / "root.crt", "root_key": tmp / "root.key"}
    for name, (oid, eku, cn, serial) in tiers.items():
        (tmp / f"{name}.ext").write_text(
            f"basicConstraints = critical, CA:TRUE, pathlen:0\n"
            f"keyUsage = critical, digitalSignature, keyCertSign, cRLSign\n"
            f"extendedKeyUsage = {eku}\n"
            f"certificatePolicies = {oid}\n",
            encoding="utf-8",
        )
        run_openssl(["ecparam", "-name", "secp384r1", "-genkey", "-noout", "-out", f"{name}.key"], tmp)
        run_openssl(
            ["req", "-new", "-sha384", "-key", f"{name}.key", "-subj", f"/O=DinoForgeOS/CN={cn}", "-out", f"{name}.csr"],
            tmp,
        )
        run_openssl(
            ["x509", "-req", "-sha384", "-in", f"{name}.csr", "-CA", "root.crt", "-CAkey", "root.key", "-set_serial", serial, "-days", "30", "-extfile", f"{name}.ext", "-out", f"{name}.crt"],
            tmp,
        )
        paths[f"{name}_crt"] = tmp / f"{name}.crt"
        paths[f"{name}_key"] = tmp / f"{name}.key"
    return paths


def write_mock_oracle(script_path: Path, pki_dir: Path, force_tier_key: str | None = None, inject_key: bool = False) -> None:
    script_path.write_text(
        f"""#!/usr/bin/env python3
import base64, json, subprocess, sys, tempfile
from pathlib import Path

req = json.load(sys.stdin)
tier = req["tier"]
oid = f"1.3.6.1.4.1.61337.1.{{tier}}"
pki_dir = Path({str(pki_dir)!r})
cert_name = {force_tier_key!r} or f"tier{{tier}}"
key_path = pki_dir / f"{{cert_name}}.key"
crt_path = pki_dir / f"{{cert_name}}.crt"
root_path = pki_dir / "root.crt"

sigs = []
with tempfile.TemporaryDirectory() as td:
    for item in req["digests"]:
        digest_bin = Path(td) / "digest.bin"
        sig_bin = Path(td) / "sig.der"
        digest_bin.write_bytes(bytes.fromhex(item["sha384"]))
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", str(key_path), "-in", str(digest_bin), "-out", str(sig_bin), "-pkeyopt", "digest:sha384"],
            check=True,
        )
        der = sig_bin.read_bytes()
        sigs.append({{
            "file": item["file"],
            "sha384": item["sha384"],
            "signature_b64": base64.b64encode(der).decode("ascii"),
            "signature_hex": der.hex(),
        }})

chain_pem = crt_path.read_text(encoding="utf-8") + "\\n" + root_path.read_text(encoding="utf-8")
if {inject_key!r}:
    chain_pem += "\\n" + key_path.read_text(encoding="utf-8")

json.dump({{
    "repo": req["repo"],
    "tag": req["tag"],
    "run_id": req["run_id"],
    "tier": tier,
    "policy_oid": oid,
    "signatures": sigs,
    "cert_chain_pem": chain_pem,
    "merkle_log_index": 42,
    "leaf_hash": "ab" * 32,
}}, sys.stdout)
""",
        encoding="utf-8",
    )
    script_path.chmod(0o755)


class CiSignEspTests(unittest.TestCase):
    def setUp(self) -> None:
        self.mod = load_module()
        self.tmp = Path(tempfile.mkdtemp(prefix="df_ci_sign_esp_"))
        self.pki = create_ephemeral_pki(self.tmp)

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _stage_fixture(self) -> tuple[Path, Path]:
        esp = self.tmp / "esp"
        df_dir = esp / "EFI" / "DINOFORGE"
        df_dir.mkdir(parents=True)
        (df_dir / "KERNEL.ELF").write_bytes(b"\x7fELF" + b"DINOFORGE_TEST_KERNEL" * 64)
        (df_dir / "SYSCONFIG.BIN").write_bytes(b"DFSC" + b"\x01" * 380)

        rootfs = self.tmp / "rootfs"
        svc = rootfs / "services"
        svc.mkdir(parents=True)
        for name in ("userd", "sessiond", "serviced"):
            (svc / name).write_bytes(b"\x7fELF" + name.encode("utf-8") * 32)
        return esp, rootfs

    def test_end_to_end_esp_sysconfig_daemons_and_xtask_verify(self) -> None:
        esp, rootfs = self._stage_fixture()
        oracle = self.tmp / "oracle.py"
        write_mock_oracle(oracle, self.tmp)

        rc = self.mod.main(
            [
                "--esp",
                str(esp),
                "--rootfs",
                str(rootfs),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--tier0-cert",
                str(self.pki["tier0_crt"]),
                "--tier1-cert",
                str(self.pki["tier1_crt"]),
                "--tier2-cert",
                str(self.pki["tier2_crt"]),
                "--tag",
                "v0.2.0",
                "--repo",
                "Geramy/DinoForgeOS",
                "--run-id",
                "12345",
                "--require-signing",
                "--oracle-cmd",
                sys.executable,
                str(oracle),
            ]
        )
        self.assertEqual(rc, 0)

        kernel_path = esp / "EFI" / "DINOFORGE" / "KERNEL.ELF"
        kernel_sig = esp / "EFI" / "DINOFORGE" / "KERNEL.SIG"
        self.assertTrue(kernel_sig.is_file())
        raw_signed = kernel_path.read_bytes()
        self.assertTrue(raw_signed.endswith(b"DFSIGEND"))
        payload, trailer = self.mod.strip_dfsig_trailer(raw_signed)
        self.assertIsNotNone(trailer)
        self.assertEqual(trailer, kernel_sig.read_bytes())

        # Cross-verify attached + detached signatures using real `xtask sign-kernel --verify-only`!
        xtask_bin = REPO_ROOT / "target" / "release" / "xtask"
        cmd_prefix = (
            [str(xtask_bin)]
            if xtask_bin.is_file()
            else ["cargo", "run", "--offline", "-p", "xtask", "--"]
        )
        env = dict(os.environ, CARGO_NET_OFFLINE="true")
        attached_check = subprocess.run(
            [
                *cmd_prefix,
                "sign-kernel",
                "--input",
                str(kernel_path),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--verify-only",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(attached_check.returncode, 0, attached_check.stderr)

        unsigned_copy = self.tmp / "KERNEL.UNSIGNED.ELF"
        unsigned_copy.write_bytes(payload)
        detached_check = subprocess.run(
            [
                *cmd_prefix,
                "sign-kernel",
                "--input",
                str(unsigned_copy),
                "--detached-out",
                str(kernel_sig),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--verify-only",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(detached_check.returncode, 0, detached_check.stderr)

        # Verify Tier-0 detached signature on flat payload.bin and reject ELF payloads
        payload_bin = self.tmp / "dinoforge-nintendo-switch-1-payload.bin"
        payload_bin.write_bytes(b"\x0e\xf0\x9f\xe5" + b"DINOFORGE_SWITCH1_PAYLOAD" * 8)
        rc_payload = self.mod.main(
            [
                "--esp",
                str(esp),
                "--payload",
                str(payload_bin),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--tier0-cert",
                str(self.pki["tier0_crt"]),
                "--oracle-cmd",
                sys.executable,
                str(oracle),
            ]
        )
        self.assertEqual(rc_payload, 0)
        payload_sig = payload_bin.with_name(f"{payload_bin.name}.sig")
        self.assertTrue(payload_sig.is_file())
        self.mod.verify_openssl_tier_sig(
            payload_bin.read_bytes(),
            self.pki["tier0_crt"].read_bytes(),
            payload_sig.read_bytes(),
            self.pki["root_crt"],
            expected_tier=0,
        )

        elf_payload_bin = self.tmp / "bad-elf-payload.bin"
        elf_payload_bin.write_bytes(b"\x7fELF\x02\x01\x01\x00")
        rc_bad_payload = self.mod.main(
            [
                "--esp",
                str(esp),
                "--payload",
                str(elf_payload_bin),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--oracle-cmd",
                sys.executable,
                str(oracle),
            ]
        )
        self.assertEqual(rc_bad_payload, 1)

        # Idempotent re-sign must strip existing DFSIG01 trailer cleanly and keep same payload.
        rc2 = self.mod.main(
            [
                "--esp",
                str(esp),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--oracle-cmd",
                sys.executable,
                str(oracle),
            ]
        )
        self.assertEqual(rc2, 0)
        payload2, _ = self.mod.strip_dfsig_trailer(kernel_path.read_bytes())
        self.assertEqual(payload, payload2)

        # Verify Tier-1 DFSPKI1 container on SYSCONFIG.BIN
        syscfg_bytes = (esp / "EFI" / "DINOFORGE" / "SYSCONFIG.BIN").read_bytes()
        blob, dfspki_raw = self.mod.strip_dfspki_trailer(syscfg_bytes)
        self.assertEqual(len(blob), 384)
        self.assertIsNotNone(dfspki_raw)
        assert dfspki_raw is not None
        self.assertEqual(dfspki_raw[:8], b"DFSPKI1\x00")
        json_len = struct.unpack_from("<I", dfspki_raw, 8)[0]
        bundle = json.loads(dfspki_raw[16 : 16 + json_len].decode("utf-8"))
        self.assertEqual(bundle["schema"], "dinoforge.sysconfig.pki.v1")
        self.assertEqual(bundle["tier"], 1)
        self.assertEqual(bundle["policy_oid"], "1.3.6.1.4.1.61337.1.1")
        self.assertEqual(bundle["blob_sha384"], hashlib.sha384(blob).hexdigest())
        self.assertEqual(bundle["merkle_log_index"], 42)
        self.mod.verify_openssl_tier_sig(
            blob,
            self.pki["tier1_crt"].read_bytes(),
            base64.b64decode(bundle["signature_der_b64"]),
            self.pki["root_crt"],
            expected_tier=1,
        )

        # Verify Tier-2 signatures for staged core daemons
        for daemon in ("userd", "sessiond", "serviced"):
            daemon_sig = rootfs / "services" / f"{daemon}.sig"
            self.assertTrue(daemon_sig.is_file(), f"missing {daemon_sig}")
            self.mod.verify_openssl_tier_sig(
                (rootfs / "services" / daemon).read_bytes(),
                self.pki["tier2_crt"].read_bytes(),
                daemon_sig.read_bytes(),
                self.pki["root_crt"],
                expected_tier=2,
            )

        # Tampering signed KERNEL.ELF must fail xtask verification!
        tampered = bytearray(kernel_path.read_bytes())
        tampered[12] ^= 0x01
        tampered_path = self.tmp / "KERNEL.TAMPERED.ELF"
        tampered_path.write_bytes(bytes(tampered))
        bad_check = subprocess.run(
            [
                *cmd_prefix,
                "sign-kernel",
                "--input",
                str(tampered_path),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--verify-only",
            ],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(bad_check.returncode, 0)

    def test_fail_closed_missing_secrets_wrong_tier_and_private_key_rejection(self) -> None:
        esp, _ = self._stage_fixture()

        # 1. Missing SSH secrets with --require-signing -> fail closed (exit 1)
        old_env = {k: os.environ.pop(k, None) for k in ("DINOFORGE_CI_SIGNER_SSH_KEY", "DINOFORGE_SIGNER_HOST", "DINOFORGE_SIGNER_KNOWN_HOSTS", "DINOFORGE_REQUIRE_SIGNING")}
        try:
            rc_req = self.mod.main(["--esp", str(esp), "--require-signing"])
            self.assertEqual(rc_req, 1)

            # Partial secrets even without --require-signing -> fail closed
            os.environ["DINOFORGE_SIGNER_HOST"] = "signer.invalid"
            rc_partial = self.mod.main(["--esp", str(esp)])
            self.assertEqual(rc_partial, 1)
        finally:
            for k, v in old_env.items():
                if v is not None:
                    os.environ[k] = v
                else:
                    os.environ.pop(k, None)

        # 2. Tier-4 TLS cert attempting to sign Tier-0 kernel -> hard reject
        bad_tier_oracle = self.tmp / "bad_tier_oracle.py"
        write_mock_oracle(bad_tier_oracle, self.tmp, force_tier_key="tier4")
        rc_t4 = self.mod.main(
            [
                "--esp",
                str(esp),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--require-signing",
                "--oracle-cmd",
                sys.executable,
                str(bad_tier_oracle),
            ]
        )
        self.assertEqual(rc_t4, 1)

        # 3. Private key injected in cert_chain_pem -> hard reject
        leak_oracle = self.tmp / "leak_oracle.py"
        write_mock_oracle(leak_oracle, self.tmp, inject_key=True)
        rc_leak = self.mod.main(
            [
                "--esp",
                str(esp),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--require-signing",
                "--oracle-cmd",
                sys.executable,
                str(leak_oracle),
            ]
        )
        self.assertEqual(rc_leak, 1)

    def test_tier0_signs_switch1_stage1_bin_when_present(self) -> None:
        esp, _ = self._stage_fixture()
        stage1_path = esp / "EFI" / "DINOFORGE" / "STAGE1.BIN"
        stage1_buf = bytearray(8192)
        stage1_buf[0:4] = b"\x10\x00\x00\x14"  # AArch64 b +0x40
        stage1_buf[0x38:0x3C] = b"ARM\x64"
        stage1_buf[0x40:0x44] = b"\xdf\x4f\x03\xd5"  # msr daifset, #0xf
        stage1_path.write_bytes(bytes(stage1_buf))

        oracle = self.tmp / "oracle_stage1.py"
        write_mock_oracle(oracle, self.tmp)

        rc = self.mod.main(
            [
                "--esp",
                str(esp),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--tier0-cert",
                str(self.pki["tier0_crt"]),
                "--tier1-cert",
                str(self.pki["tier1_crt"]),
                "--tier2-cert",
                str(self.pki["tier2_crt"]),
                "--tag",
                "v0.2.0",
                "--repo",
                "Geramy/DinoForgeOS",
                "--run-id",
                "67890",
                "--require-signing",
                "--oracle-cmd",
                sys.executable,
                str(oracle),
            ]
        )
        self.assertEqual(rc, 0)

        stage1_sig = esp / "EFI" / "DINOFORGE" / "STAGE1.BIN.sig"
        self.assertTrue(stage1_sig.is_file(), "STAGE1.BIN.sig must be emitted")
        self.mod.verify_openssl_tier_sig(
            stage1_path.read_bytes(),
            self.pki["tier0_crt"].read_bytes(),
            stage1_sig.read_bytes(),
            self.pki["root_crt"],
            expected_tier=0,
        )

        # Tampering with STAGE1.BIN must fail Tier-0 signature verification
        tampered = bytearray(stage1_path.read_bytes())
        tampered[0x40] ^= 0xFF
        with self.assertRaises(self.mod.SigningError):
            self.mod.verify_openssl_tier_sig(
                bytes(tampered),
                self.pki["tier0_crt"].read_bytes(),
                stage1_sig.read_bytes(),
                self.pki["root_crt"],
                expected_tier=0,
            )

        # ELF header in STAGE1.BIN must be rejected
        stage1_path.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 64)
        rc_bad = self.mod.main(
            [
                "--esp",
                str(esp),
                "--root-ca",
                str(self.pki["root_crt"]),
                "--tier0-cert",
                str(self.pki["tier0_crt"]),
                "--oracle-cmd",
                sys.executable,
                str(oracle),
            ]
        )
        self.assertEqual(rc_bad, 1)


if __name__ == "__main__":
    unittest.main()
