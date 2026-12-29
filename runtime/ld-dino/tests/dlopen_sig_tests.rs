//! Integration tests for ELF64 `.dinoforge.sig` verification, ECDSA P-384 PKI
//! chain + CRL checks, and 5-tier `TrustTier` enforcement on `dlopen` / `DT_NEEDED`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use kernel_crypto_pki::{
    OID_DINOFORGE_TIER_2, OID_DINOFORGE_TIER_3, OID_DINOFORGE_TIER_4, PkiError, PkiTier,
    PkiVerifier, ValidityClock, X509Certificate,
};
use ld_dino::auxv::{
    AT_BASE, AT_DINO_BOOT_STATUS, AT_DINO_TRUST_TIER, AT_DINO_VERIFY_POLICY, AT_ENTRY, AT_EXECFN,
    AT_NULL, AT_PAGESZ, AT_PHDR, AT_PHENT, AT_PHNUM, SysvStackView, parse_sysv_stack_raw,
};
use ld_dino::bloom::GnuHashBuilder;
use ld_dino::elf64::{
    DT_GNU_HASH, DT_NULL, DT_SONAME, DT_STRSZ, DT_STRTAB, DT_SYMENT, DT_SYMTAB, ELF64_EHDR_SIZE,
    ELF64_PHDR_SIZE, ELF64_SYM_SIZE, ELFCLASS64, ELFDATA2LSB, ELFMAG, ET_DYN, EV_CURRENT,
    Elf64Machine, PF_R, PF_W, PF_X, PT_DYNAMIC, PT_LOAD, SHN_UNDEF, STB_GLOBAL, STT_FUNC,
};
use ld_dino::loader::{DsoHandle, DynamicLinker, InMemoryDsoStore, LoadError};
use ld_dino::runtime::{LiveBackend, LiveLinker, RTLD_GLOBAL, RTLD_NOW};
use ld_dino::sig_verify::{
    DsoSigError, DsoVerifyConfig, pinned_user_pki_verifier, verify_elf64_dso_bytes,
    verify_elf64_dso_stream,
};
use runtime_abi::elf_sig::{
    DINO_SIG_FLAG_DIGEST_SHA384, DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE, ElfSigLocation,
    ElfVerifyPolicy, TrustTier, encode_envelope_into, find_elf64_signature, required_envelope_len,
    visit_elf64_covered_payload,
};
use runtime_abi::syscall::{PROT_W, PROT_X};
use sha2::{Digest, Sha384};

const RX_VADDR: u64 = 0x0000;
const RX_SIZE: u64 = 0x2000;
const RW_SIZE: u64 = 0x2000;

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "ld_dino_sig_tests_{}_{}_{}",
            tag,
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&path).unwrap();
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn repo_certs_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../config/certs")
}

fn run_openssl(args: &[&str], cwd: &Path) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(cwd)
        .output()
        .expect("openssl CLI required for signature test fixtures");
    assert!(
        out.status.success(),
        "openssl {:?} failed:\n{}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn issue_p384_cert(
    dir: &Path,
    name: &str,
    cn: &str,
    ext_cfg: &str,
    ca_cert: Option<&str>,
    ca_key: Option<&str>,
    serial_hex: &str,
) {
    run_openssl(
        &[
            "ecparam",
            "-name",
            "secp384r1",
            "-genkey",
            "-noout",
            "-out",
            &format!("{name}.key"),
        ],
        dir,
    );
    fs::write(dir.join(format!("{name}.ext")), ext_cfg).unwrap();
    run_openssl(
        &[
            "req",
            "-new",
            "-sha384",
            "-key",
            &format!("{name}.key"),
            "-subj",
            &format!("/O=DinoForgeOS/CN={cn}"),
            "-out",
            &format!("{name}.csr"),
        ],
        dir,
    );
    match (ca_cert, ca_key) {
        (None, None) => run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-signkey",
                &format!("{name}.key"),
                "-set_serial",
                serial_hex,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        (Some(cc), Some(ck)) => run_openssl(
            &[
                "x509",
                "-req",
                "-sha384",
                "-in",
                &format!("{name}.csr"),
                "-CA",
                cc,
                "-CAkey",
                ck,
                "-set_serial",
                serial_hex,
                "-days",
                "365",
                "-extfile",
                &format!("{name}.ext"),
                "-out",
                &format!("{name}.crt"),
            ],
            dir,
        ),
        _ => unreachable!(),
    }
}

struct PkiFixture {
    _tmp: TempDirGuard,
    dir: PathBuf,
    clock: ValidityClock,
    tier2_ca: X509Certificate,
    tier3_ca: X509Certificate,
    leaf2_der: Vec<u8>,
    leaf3_a_cert: X509Certificate,
    leaf3_a_der: Vec<u8>,
    leaf3_b_der: Vec<u8>,
    leaf3_rev_der: Vec<u8>,
    leaf4_tls_der: Vec<u8>,
    crl_pem: Vec<u8>,
    root_cert: X509Certificate,
}

impl PkiFixture {
    fn build(tag: &str) -> Self {
        let tmp = TempDirGuard::new(tag);
        let dir = tmp.path.clone();

        issue_p384_cert(
            &dir,
            "root-ca",
            "DinoForgeOS Root CA",
            "basicConstraints = critical, CA:TRUE, pathlen:1\nkeyUsage = critical, keyCertSign, cRLSign\n",
            None,
            None,
            "0x01",
        );
        issue_p384_cert(
            &dir,
            "tier2",
            "Tier 2 System CA",
            &format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_2}\n"
            ),
            Some("root-ca.crt"),
            Some("root-ca.key"),
            "0x12",
        );
        issue_p384_cert(
            &dir,
            "tier3",
            "Tier 3 App CA",
            &format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
            ),
            Some("root-ca.crt"),
            Some("root-ca.key"),
            "0x13",
        );
        issue_p384_cert(
            &dir,
            "tier4",
            "Tier 4 TLS CA",
            &format!(
                "basicConstraints = critical, CA:TRUE, pathlen:0\nkeyUsage = critical, keyCertSign, cRLSign\nextendedKeyUsage = critical, serverAuth, clientAuth\ncertificatePolicies = {OID_DINOFORGE_TIER_4}\n"
            ),
            Some("root-ca.crt"),
            Some("root-ca.key"),
            "0x14",
        );

        let leaf2_ext = format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_2}\n"
        );
        issue_p384_cert(
            &dir,
            "leaf2",
            "DinoForge System Libraries",
            &leaf2_ext,
            Some("tier2.crt"),
            Some("tier2.key"),
            "0x22",
        );

        let leaf3_ext = format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature\nextendedKeyUsage = critical, codeSigning\ncertificatePolicies = {OID_DINOFORGE_TIER_3}\n"
        );
        issue_p384_cert(
            &dir,
            "leaf3_a",
            "Acme Verified Apps",
            &leaf3_ext,
            Some("tier3.crt"),
            Some("tier3.key"),
            "0x31",
        );
        issue_p384_cert(
            &dir,
            "leaf3_b",
            "Other Verified Vendor",
            &leaf3_ext,
            Some("tier3.crt"),
            Some("tier3.key"),
            "0x32",
        );
        issue_p384_cert(
            &dir,
            "leaf3_rev",
            "Compromised App Publisher",
            &leaf3_ext,
            Some("tier3.crt"),
            Some("tier3.key"),
            "0x3377",
        );

        let leaf4_ext = format!(
            "basicConstraints = critical, CA:FALSE\nkeyUsage = critical, digitalSignature, keyEncipherment\nextendedKeyUsage = critical, serverAuth, clientAuth\ncertificatePolicies = {OID_DINOFORGE_TIER_4}\n"
        );
        issue_p384_cert(
            &dir,
            "leaf4",
            "tls.dinoforge.local",
            &leaf4_ext,
            Some("tier4.crt"),
            Some("tier4.key"),
            "0x41",
        );

        // Revoke leaf3_rev under tier3 CA and generate CRL PEM
        fs::create_dir_all(dir.join("crl_db")).unwrap();
        fs::write(dir.join("crl_db/index.txt"), "").unwrap();
        fs::write(dir.join("crl_db/crlnumber"), "01\n").unwrap();
        fs::write(
            dir.join("ca.cnf"),
            format!(
                "[ ca ]\ndefault_ca = CA_default\n[ CA_default ]\ndatabase = {db}/index.txt\ncrlnumber = {db}/crlnumber\ndefault_md = sha384\ndefault_crl_days = 30\n",
                db = dir.join("crl_db").display()
            ),
        )
        .unwrap();
        run_openssl(
            &[
                "ca",
                "-config",
                "ca.cnf",
                "-revoke",
                "leaf3_rev.crt",
                "-cert",
                "tier3.crt",
                "-keyfile",
                "tier3.key",
            ],
            &dir,
        );
        run_openssl(
            &[
                "ca",
                "-config",
                "ca.cnf",
                "-gencrl",
                "-cert",
                "tier3.crt",
                "-keyfile",
                "tier3.key",
                "-out",
                "tier3.crl",
            ],
            &dir,
        );

        let load_cert = |name: &str| {
            X509Certificate::from_pem_or_der(&fs::read(dir.join(format!("{name}.crt"))).unwrap())
                .unwrap()
        };
        let root_cert = load_cert("root-ca");
        let tier2_ca = load_cert("tier2");
        let tier3_ca = load_cert("tier3");
        let leaf2 = load_cert("leaf2");
        let leaf3_a = load_cert("leaf3_a");
        let leaf3_b = load_cert("leaf3_b");
        let leaf3_rev = load_cert("leaf3_rev");
        let leaf4 = load_cert("leaf4");
        let crl_pem = fs::read(dir.join("tier3.crl")).unwrap();
        let clock = ValidityClock::UnixTime(root_cert.not_before + 60);

        Self {
            _tmp: tmp,
            dir,
            clock,
            tier2_ca,
            tier3_ca,
            leaf2_der: leaf2.raw_der,
            leaf3_a_der: leaf3_a.raw_der.clone(),
            leaf3_a_cert: leaf3_a,
            leaf3_b_der: leaf3_b.raw_der,
            leaf3_rev_der: leaf3_rev.raw_der,
            leaf4_tls_der: leaf4.raw_der,
            crl_pem,
            root_cert,
        }
    }

    fn verifier(&self) -> PkiVerifier {
        let mut v = PkiVerifier::with_custom_root(self.root_cert.clone(), self.clock).unwrap();
        v.add_tier_ca(PkiTier::Tier2System, self.tier2_ca.clone(), self.clock)
            .unwrap();
        v.add_tier_ca(PkiTier::Tier3App, self.tier3_ca.clone(), self.clock)
            .unwrap();
        v
    }

    fn verifier_with_tier4_for_negative_test(&self) -> PkiVerifier {
        let mut v = self.verifier();
        // Even if Tier-4 CA is registered on verifier, DSO verification MUST reject Tier-4 certs.
        let tier4 = X509Certificate::from_pem_or_der(&fs::read(self.dir.join("tier4.crt")).unwrap())
            .unwrap();
        v.add_tier_ca(PkiTier::Tier4Tls, tier4, self.clock).unwrap();
        v
    }

    fn sign_bytes(&self, key_name: &str, payload: &[u8]) -> Vec<u8> {
        let payload_path = self.dir.join("sign_payload.bin");
        let sig_path = self.dir.join("sign_payload.sig");
        fs::write(&payload_path, payload).unwrap();
        run_openssl(
            &[
                "dgst",
                "-sha384",
                "-sign",
                &format!("{key_name}.key"),
                "-out",
                sig_path.to_str().unwrap(),
                payload_path.to_str().unwrap(),
            ],
            &self.dir,
        );
        fs::read(&sig_path).unwrap()
    }

    /// Appends a real ELF64 `.dinoforge.sig` section + `.shstrtab` + section headers to `base_elf`
    /// using `DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE | DINO_SIG_FLAG_DIGEST_SHA384`.
    fn sign_elf_section(&self, base_elf: &[u8], tier: u32, key_name: &str, leaf_der: &[u8]) -> Vec<u8> {
        let mut out = base_elf.to_vec();
        let shstrtab: &[u8] = b"\0.shstrtab\0.dinoforge.sig\0";
        let shstr_off = out.len() as u64;
        out.extend_from_slice(shstrtab);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        let shoff = out.len() as u64;
        let shdr_table_size = 3 * 64;
        let sig_off = shoff + shdr_table_size as u64;

        // Patch Ehdr fields before hashing PT_LOAD coverage (e_shoff is fixed before sig payload)
        out[40..48].copy_from_slice(&shoff.to_le_bytes());
        out[58..60].copy_from_slice(&64u16.to_le_bytes());
        out[60..62].copy_from_slice(&3u16.to_le_bytes());
        out[62..64].copy_from_slice(&1u16.to_le_bytes());

        let flags = DINO_SIG_FLAG_ELF_PT_LOAD_COVERAGE | DINO_SIG_FLAG_DIGEST_SHA384;
        let mut hasher = Sha384::new();
        let dummy_loc = ElfSigLocation::Section {
            offset: out.len(),
            size: 0,
        };
        let covered_len = visit_elf64_covered_payload(&out, dummy_loc, flags, |chunk| {
            hasher.update(chunk);
        })
        .unwrap();
        let digest: [u8; 48] = hasher.finalize().into();
        let sig_der = self.sign_bytes(key_name, &digest);

        let env_len = required_envelope_len(leaf_der.len(), 0, sig_der.len()).unwrap();
        let mut env_buf = vec![0u8; env_len];
        encode_envelope_into(
            tier,
            covered_len,
            leaf_der,
            &[],
            &sig_der,
            flags,
            &mut env_buf,
        )
        .unwrap();

        // [0] SHT_NULL
        out.extend_from_slice(&[0u8; 64]);
        // [1] .shstrtab (offset 1 in shstrtab, SHT_STRTAB = 3)
        out.extend_from_slice(&make_shdr(1, 3, shstr_off, shstrtab.len() as u64, 1));
        // [2] .dinoforge.sig (offset 11 in shstrtab, SHT_PROGBITS = 1)
        out.extend_from_slice(&make_shdr(11, 1, sig_off, env_len as u64, 8));
        out.extend_from_slice(&env_buf);

        assert!(matches!(
            find_elf64_signature(&out),
            Ok(Some((ElfSigLocation::Section { .. }, _)))
        ));
        out
    }

    fn sign_elf_trailer(
        &self,
        base_elf: &[u8],
        tier: u32,
        key_name: &str,
        leaf_der: &[u8],
    ) -> Vec<u8> {
        let sig_der = self.sign_bytes(key_name, base_elf);
        let env_len = required_envelope_len(leaf_der.len(), 0, sig_der.len()).unwrap();
        let mut env_buf = vec![0u8; env_len];
        encode_envelope_into(
            tier,
            base_elf.len() as u64,
            leaf_der,
            &[],
            &sig_der,
            0,
            &mut env_buf,
        )
        .unwrap();
        let mut out = base_elf.to_vec();
        out.extend_from_slice(&env_buf);
        assert!(matches!(
            find_elf64_signature(&out),
            Ok(Some((ElfSigLocation::AttachedTrailer { .. }, _)))
        ));
        out
    }
}

fn make_shdr(
    sh_name: u32,
    sh_type: u32,
    sh_offset: u64,
    sh_size: u64,
    sh_addralign: u64,
) -> [u8; 64] {
    let mut s = [0u8; 64];
    s[0..4].copy_from_slice(&sh_name.to_le_bytes());
    s[4..8].copy_from_slice(&sh_type.to_le_bytes());
    s[24..32].copy_from_slice(&sh_offset.to_le_bytes());
    s[32..40].copy_from_slice(&sh_size.to_le_bytes());
    s[48..56].copy_from_slice(&sh_addralign.to_le_bytes());
    s
}

/// Builds a valid minimal ELF64 `ET_DYN` DSO (`AArch64`) with exported symbol `export_sym`.
fn build_minimal_dso(soname: &str, export_sym: &str, rx_extra_pages: u64) -> Vec<u8> {
    let rx_size = RX_SIZE + rx_extra_pages * 4096;
    let rw_vaddr = rx_size;
    let total_len = (rx_size + RW_SIZE) as usize;
    let mut img = vec![0u8; total_len];

    // Ehdr
    img[0..4].copy_from_slice(&ELFMAG);
    img[4] = ELFCLASS64;
    img[5] = ELFDATA2LSB;
    img[6] = EV_CURRENT;
    img[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
    img[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64 = 183
    img[20..24].copy_from_slice(&1u32.to_le_bytes());
    img[24..32].copy_from_slice(&0x1000u64.to_le_bytes());
    img[32..40].copy_from_slice(&(ELF64_EHDR_SIZE as u64).to_le_bytes());
    img[52..54].copy_from_slice(&(ELF64_EHDR_SIZE as u16).to_le_bytes());
    img[54..56].copy_from_slice(&(ELF64_PHDR_SIZE as u16).to_le_bytes());
    img[56..58].copy_from_slice(&3u16.to_le_bytes());

    let strtab_off: usize = 0x300;
    let symtab_off: usize = 0x500;
    let gnuhash_off: usize = 0x700;
    let dynamic_off: usize = rw_vaddr as usize;

    let mut strtab = vec![0u8];
    let soname_off = strtab.len() as u32;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);
    let sym_off = strtab.len() as u32;
    strtab.extend_from_slice(export_sym.as_bytes());
    strtab.push(0);
    img[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

    // Symtab: [0]=UNDEF, [1]=export_sym
    let mut sym = [0u8; ELF64_SYM_SIZE];
    sym[0..4].copy_from_slice(&sym_off.to_le_bytes());
    sym[4] = (STB_GLOBAL << 4) | (STT_FUNC & 0xf);
    sym[6..8].copy_from_slice(&1u16.to_le_bytes());
    sym[8..16].copy_from_slice(&0x1100u64.to_le_bytes());
    sym[16..24].copy_from_slice(&64u64.to_le_bytes());
    img[symtab_off + ELF64_SYM_SIZE..symtab_off + 2 * ELF64_SYM_SIZE].copy_from_slice(&sym);

    let gnu_hash = GnuHashBuilder::tuned(1, 1).build(&[export_sym]);
    img[gnuhash_off..gnuhash_off + gnu_hash.section_bytes.len()]
        .copy_from_slice(&gnu_hash.section_bytes);

    // PT_DYNAMIC inside RW segment
    let dyn_ents: [(i64, u64); 8] = [
        (DT_SONAME, soname_off as u64),
        (DT_STRTAB, strtab_off as u64),
        (DT_STRSZ, strtab.len() as u64),
        (DT_SYMTAB, symtab_off as u64),
        (DT_SYMENT, ELF64_SYM_SIZE as u64),
        (DT_GNU_HASH, gnuhash_off as u64),
        (0x1e /* DT_FLAGS */, 0),
        (DT_NULL, 0),
    ];
    for (idx, (tag, val)) in dyn_ents.iter().enumerate() {
        let off = dynamic_off + idx * 16;
        img[off..off + 8].copy_from_slice(&tag.to_le_bytes());
        img[off + 8..off + 16].copy_from_slice(&val.to_le_bytes());
    }

    // Phdrs: [0] PT_LOAD RX, [1] PT_LOAD RW, [2] PT_DYNAMIC
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE,
        PT_LOAD,
        PF_R | PF_X,
        0,
        RX_VADDR,
        rx_size,
        rx_size,
    );
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE + ELF64_PHDR_SIZE,
        PT_LOAD,
        PF_R | PF_W,
        rw_vaddr,
        rw_vaddr,
        RW_SIZE,
        RW_SIZE,
    );
    write_phdr(
        &mut img,
        ELF64_EHDR_SIZE + 2 * ELF64_PHDR_SIZE,
        PT_DYNAMIC,
        PF_R | PF_W,
        rw_vaddr,
        rw_vaddr,
        (dyn_ents.len() * 16) as u64,
        (dyn_ents.len() * 16) as u64,
    );

    img
}

#[allow(clippy::too_many_arguments)]
fn write_phdr(
    img: &mut [u8],
    off: usize,
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_filesz: u64,
    p_memsz: u64,
) {
    img[off..off + 4].copy_from_slice(&p_type.to_le_bytes());
    img[off + 4..off + 8].copy_from_slice(&p_flags.to_le_bytes());
    img[off + 8..off + 16].copy_from_slice(&p_offset.to_le_bytes());
    img[off + 16..off + 24].copy_from_slice(&p_vaddr.to_le_bytes());
    img[off + 24..off + 32].copy_from_slice(&p_vaddr.to_le_bytes());
    img[off + 32..off + 40].copy_from_slice(&p_filesz.to_le_bytes());
    img[off + 40..off + 48].copy_from_slice(&p_memsz.to_le_bytes());
    img[off + 48..off + 56].copy_from_slice(&4096u64.to_le_bytes());
    let _ = SHN_UNDEF;
}

struct SigMockBackend {
    files: BTreeMap<String, Vec<u8>>,
    open_errors: BTreeMap<String, isize>,
    open_caps: BTreeMap<u32, String>,
    next_cap: u32,
    next_anon_va: u64,
    pages: BTreeMap<u64, [u8; 4096]>,
    tls_base_set: Option<u64>,
    clock: ValidityClock,
}

impl SigMockBackend {
    fn new(clock: ValidityClock) -> Self {
        Self {
            files: BTreeMap::new(),
            open_errors: BTreeMap::new(),
            open_caps: BTreeMap::new(),
            next_cap: 100,
            next_anon_va: 0x0000_5000_0000_0000,
            pages: BTreeMap::new(),
            tls_base_set: None,
            clock,
        }
    }

    fn insert_file(&mut self, path: &str, bytes: Vec<u8>) {
        self.files.insert(path.to_string(), bytes);
    }

    fn insert_open_error(&mut self, path: &str, errno: isize) {
        self.open_errors.insert(path.to_string(), errno);
    }

    fn map_raw_image(&mut self, base_va: u64, img: &[u8]) {
        let pages = img.len().div_ceil(4096);
        for p in 0..pages {
            let mut page = [0u8; 4096];
            let s = p * 4096;
            let n = (img.len() - s).min(4096);
            page[..n].copy_from_slice(&img[s..s + n]);
            self.pages.insert(base_va + (p as u64) * 4096, page);
        }
    }
}

impl LiveBackend for SigMockBackend {
    fn open_and_read_header(&mut self, path: &str, max_bytes: usize) -> Result<(u32, Vec<u8>), isize> {
        if let Some(&errno) = self.open_errors.get(path) {
            return Err(errno);
        }
        let bytes = self.files.get(path).ok_or(-2isize)?;
        let cap = self.next_cap;
        self.next_cap += 1;
        self.open_caps.insert(cap, path.to_string());
        let n = bytes.len().min(max_bytes);
        Ok((cap, bytes[..n].to_vec()))
    }

    fn map_file_segment(
        &mut self,
        file_cap: u32,
        file_offset: u64,
        len: u64,
        prot: u32,
        hint_va: u64,
    ) -> Result<u64, isize> {
        if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
            return Err(-1);
        }
        let path = self.open_caps.get(&file_cap).ok_or(-9isize)?.clone();
        let file_bytes = self.files.get(&path).ok_or(-2isize)?;
        let pages = (len as usize).div_ceil(4096);
        let base_va = if hint_va != 0 {
            hint_va
        } else {
            let v = self.next_anon_va;
            self.next_anon_va += (pages as u64) * 4096 + 0x1000;
            v
        };
        for p in 0..pages {
            let page_va = base_va + (p as u64) * 4096;
            let foff = file_offset + (p as u64) * 4096;
            let mut page = [0u8; 4096];
            if (foff as usize) < file_bytes.len() {
                let n = (file_bytes.len() - foff as usize).min(4096);
                page[..n].copy_from_slice(&file_bytes[foff as usize..foff as usize + n]);
            }
            self.pages.insert(page_va, page);
        }
        Ok(base_va)
    }

    fn mmap_anon(&mut self, hint_va: u64, len: u64, prot: u32, _flags: u32) -> Result<u64, isize> {
        if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
            return Err(-1);
        }
        let pages = (len as usize).div_ceil(4096);
        let base_va = if hint_va != 0 {
            hint_va
        } else {
            let v = self.next_anon_va;
            self.next_anon_va += (pages as u64) * 4096 + 0x1000;
            v
        };
        for p in 0..pages {
            self.pages.insert(base_va + (p as u64) * 4096, [0u8; 4096]);
        }
        Ok(base_va)
    }

    fn protect_va(&mut self, _addr: u64, _len: u64, prot: u32) -> Result<(), isize> {
        if (prot & PROT_W) != 0 && (prot & PROT_X) != 0 {
            return Err(-1);
        }
        Ok(())
    }

    fn set_tls_base(&mut self, tp: u64) -> Result<(), isize> {
        self.tls_base_set = Some(tp);
        Ok(())
    }

    fn tls_base(&self) -> u64 {
        self.tls_base_set.unwrap_or(0)
    }

    fn tlsdesc_trampolines(&self) -> (u64, u64) {
        (0x0000_7000_0000_9000, 0x0000_7000_0000_9100)
    }

    fn close_cap(&mut self, cap_id: u32) {
        self.open_caps.remove(&cap_id);
    }

    fn cap_file_len(&mut self, file_cap: u32) -> Result<u64, isize> {
        let path = self.open_caps.get(&file_cap).ok_or(-9isize)?;
        let file_bytes = self.files.get(path).ok_or(-2isize)?;
        Ok(file_bytes.len() as u64)
    }

    fn read_cap_range(&mut self, file_cap: u32, offset: u64, out: &mut [u8]) -> Result<usize, isize> {
        if out.len() > 65536 {
            // Match kernel `MAX_IO_CHUNK = 65536` invariant (`handle_fs_read` returns `-EINVAL`).
            return Err(-22);
        }
        let path = self.open_caps.get(&file_cap).ok_or(-9isize)?;
        let file_bytes = self.files.get(path).ok_or(-2isize)?;
        let off = offset as usize;
        if off >= file_bytes.len() {
            return Ok(0);
        }
        let n = (file_bytes.len() - off).min(out.len());
        out[..n].copy_from_slice(&file_bytes[off..off + n]);
        Ok(n)
    }

    fn read_optional_file(&mut self, path: &str) -> Option<Vec<u8>> {
        self.files.get(path).cloned()
    }

    fn validity_clock(&self) -> ValidityClock {
        self.clock
    }

    fn read_mem_bytes(&self, va: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        for i in 0..len {
            let cur = va + i as u64;
            let page = self.pages.get(&(cur & !4095))?;
            out.push(page[(cur & 4095) as usize]);
        }
        Some(out)
    }

    fn read_mem_cstr(&self, va: u64, max_len: usize) -> Option<String> {
        let mut out = Vec::new();
        for i in 0..max_len {
            let cur = va + i as u64;
            let page = self.pages.get(&(cur & !4095))?;
            let b = page[(cur & 4095) as usize];
            if b == 0 {
                break;
            }
            out.push(b);
        }
        String::from_utf8(out).ok()
    }

    fn read_mem_u64(&self, va: u64) -> Option<u64> {
        let b = self.read_mem_bytes(va, 8)?;
        Some(u64::from_le_bytes(b.try_into().unwrap()))
    }

    fn write_mem_u64(&mut self, va: u64, val: u64) -> bool {
        self.copy_to_mem(va, &val.to_le_bytes())
    }

    fn copy_to_mem(&mut self, dst_va: u64, src: &[u8]) -> bool {
        for (i, &b) in src.iter().enumerate() {
            let cur = dst_va + i as u64;
            let Some(page) = self.pages.get_mut(&(cur & !4095)) else {
                return false;
            };
            page[(cur & 4095) as usize] = b;
        }
        true
    }

    fn zero_mem(&mut self, dst_va: u64, len: usize) -> bool {
        for i in 0..len {
            let cur = dst_va + i as u64;
            let Some(page) = self.pages.get_mut(&(cur & !4095)) else {
                return false;
            };
            page[(cur & 4095) as usize] = 0;
        }
        true
    }
}

fn bootstrap_live_linker_via_auxv(
    mut backend: SigMockBackend,
    verifier: PkiVerifier,
    execfn: &str,
    main_bytes: &[u8],
    proc_tier: TrustTier,
    policy: ElfVerifyPolicy,
    boot_status: u8,
) -> LiveLinker<SigMockBackend> {
    let main_base: u64 = 0x0040_0000;
    backend.map_raw_image(main_base, main_bytes);
    let interp_base: u64 = 0x0000_7000_0000_0000;
    let interp_img = build_minimal_dso("ld-dino.so", "__ld_dummy", 0);
    backend.map_raw_image(interp_base, &interp_img);

    let mut execfn_nul = execfn.as_bytes().to_vec();
    execfn_nul.push(0);
    let arg0 = b"/bin/app\0";
    let env0 = b"PATH=/bin\0";
    let words: Vec<u64> = vec![
        1,
        arg0.as_ptr() as u64,
        0,
        env0.as_ptr() as u64,
        0,
        AT_PHDR,
        main_base + ELF64_EHDR_SIZE as u64,
        AT_PHENT,
        ELF64_PHDR_SIZE as u64,
        AT_PHNUM,
        3,
        AT_PAGESZ,
        4096,
        AT_BASE,
        interp_base,
        AT_ENTRY,
        main_base + 0x1000,
        AT_EXECFN,
        execfn_nul.as_ptr() as u64,
        AT_DINO_TRUST_TIER,
        proc_tier as u64,
        AT_DINO_VERIFY_POLICY,
        policy as u64,
        AT_DINO_BOOT_STATUS,
        boot_status as u64,
        AT_NULL,
        0,
    ];
    let raw = unsafe { parse_sysv_stack_raw(words.as_ptr()) }.unwrap();
    let stack = unsafe { SysvStackView::from_raw(&raw) };
    let clock = backend.clock;
    let mut linker = LiveLinker::new(backend);
    // Keep `enabled = false` so `bootstrap_from_stack` parses `AT_DINO_*` auxv directly,
    // while carrying the ephemeral test PKI verifier.
    linker.set_sig_config(
        DsoVerifyConfig::disabled()
            .with_custom_verifier(verifier)
            .with_clock(clock),
    );
    linker
        .bootstrap_from_stack(&stack, Elf64Machine::AArch64)
        .unwrap();
    linker
}

#[test]
fn pinned_user_pki_verifier_loads_real_repo_cas() {
    let certs_dir = repo_certs_dir();
    let root = X509Certificate::from_pem_or_der(
        &fs::read(certs_dir.join("dinoforge-root-ca.crt")).unwrap(),
    )
    .unwrap();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        .max(root.not_before + 60);
    let verifier = pinned_user_pki_verifier(ValidityClock::UnixTime(now), &[]).unwrap();
    assert_eq!(verifier.tier_cas.len(), 5);
    assert!(verifier.tier_cas.iter().any(|(t, _)| *t == PkiTier::Tier0Kernel));
    assert!(verifier.tier_cas.iter().any(|(t, _)| *t == PkiTier::Tier1Driver));
    assert!(verifier.tier_cas.iter().any(|(t, _)| *t == PkiTier::Tier2System));
    assert!(verifier.tier_cas.iter().any(|(t, _)| *t == PkiTier::Tier3App));
    assert!(verifier.tier_cas.iter().any(|(t, _)| *t == PkiTier::Tier4Tls));
}

#[test]
fn tier2_system_process_verifies_tier2_so_and_refuses_tier3_downgrade_and_unsigned() {
    let pki = PkiFixture::build("t2_enforce");
    let libsys_raw = build_minimal_dso("libsys.so", "sys_init", 0);
    let libsys_signed = pki.sign_elf_section(
        &libsys_raw,
        TrustTier::Tier2System as u32,
        "leaf2",
        &pki.leaf2_der,
    );

    let libapp_raw = build_minimal_dso("libapp_a.so", "app_fn", 0);
    let libapp_signed = pki.sign_elf_section(
        &libapp_raw,
        TrustTier::Tier3VerifiedApp as u32,
        "leaf3_a",
        &pki.leaf3_a_der,
    );
    let unsigned_raw = build_minimal_dso("libunsigned.so", "unsig_fn", 0);

    // 1. In-memory DynamicLinker (Tier-2 Enforcing)
    let mut store = InMemoryDsoStore::new();
    store.insert("libsys.so", libsys_signed.clone());
    store.insert("libapp_a.so", libapp_signed.clone());
    store.insert("libunsigned.so", unsigned_raw.clone());

    let mut dl = DynamicLinker::new();
    dl.set_sig_config(
        DsoVerifyConfig::enforcing(TrustTier::Tier2System)
            .with_custom_verifier(pki.verifier())
            .with_clock(pki.clock),
    );

    let sys_h = dl.dlopen("libsys.so", &store).unwrap();
    assert_eq!(dl.dso_trust_tier(sys_h), Some(TrustTier::Tier2System));
    assert!(dl.dso_attestation(sys_h).unwrap().verified);

    let err_t3 = dl.dlopen("libapp_a.so", &store).unwrap_err();
    assert!(matches!(
        err_t3,
        LoadError::Signature(DsoSigError::TierViolation {
            process_tier: TrustTier::Tier2System,
            dso_tier: TrustTier::Tier3VerifiedApp
        })
    ));

    let err_unsig = dl.dlopen("libunsigned.so", &store).unwrap_err();
    assert!(matches!(
        err_unsig,
        LoadError::Signature(DsoSigError::MissingSignature)
    ));

    // 2. Full LiveLinker driven by AT_DINO_TRUST_TIER=2, AT_DINO_VERIFY_POLICY=1
    let mut backend = SigMockBackend::new(pki.clock);
    let main_signed = pki.sign_elf_section(
        &build_minimal_dso("init", "main", 0),
        TrustTier::Tier2System as u32,
        "leaf2",
        &pki.leaf2_der,
    );
    backend.insert_file("/bin/init", main_signed.clone());
    backend.insert_file("/lib/libsys.so", libsys_signed);
    backend.insert_file("/lib/libapp_a.so", libapp_signed);
    backend.insert_file("/lib/libunsigned.so", unsigned_raw);

    let mut live = bootstrap_live_linker_via_auxv(
        backend,
        pki.verifier(),
        "/bin/init",
        &main_signed,
        TrustTier::Tier2System,
        ElfVerifyPolicy::Enforcing,
        1,
    );

    let h = live.c_dlopen(Some("libsys.so"), RTLD_NOW | RTLD_GLOBAL);
    assert_ne!(h, 0);
    assert_eq!(
        live.dso_trust_tier(DsoHandle(h as u32)),
        Some(TrustTier::Tier2System)
    );

    let h_t3 = live.c_dlopen(Some("libapp_a.so"), RTLD_NOW);
    assert_eq!(h_t3, 0);
    let err_msg = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_msg.contains("tier isolation"),
        "unexpected dlerror: {err_msg}"
    );

    let h_unsig = live.c_dlopen(Some("libunsigned.so"), RTLD_NOW);
    assert_eq!(h_unsig, 0);
    let err_msg = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_msg.contains("unsigned DSO"),
        "unexpected dlerror: {err_msg}"
    );
}

#[test]
fn tier3_verified_app_allows_tier2_and_same_publisher_but_refuses_cross_publisher() {
    let pki = PkiFixture::build("t3_publisher");
    let main_t3_a = pki.sign_elf_section(
        &build_minimal_dso("acme_app", "main", 0),
        TrustTier::Tier3VerifiedApp as u32,
        "leaf3_a",
        &pki.leaf3_a_der,
    );
    let libsys_t2 = pki.sign_elf_section(
        &build_minimal_dso("libsys.so", "sys_api", 0),
        TrustTier::Tier2System as u32,
        "leaf2",
        &pki.leaf2_der,
    );
    let lib_same_pub = pki.sign_elf_section(
        &build_minimal_dso("libacme_core.so", "acme_core", 0),
        TrustTier::Tier3VerifiedApp as u32,
        "leaf3_a",
        &pki.leaf3_a_der,
    );
    let lib_other_pub = pki.sign_elf_section(
        &build_minimal_dso("libother.so", "other_fn", 0),
        TrustTier::Tier3VerifiedApp as u32,
        "leaf3_b",
        &pki.leaf3_b_der,
    );

    let mut backend = SigMockBackend::new(pki.clock);
    backend.insert_file("/apps/acme/acme_app", main_t3_a.clone());
    backend.insert_file("/lib/libsys.so", libsys_t2);
    backend.insert_file("/lib/libacme_core.so", lib_same_pub);
    backend.insert_file("/lib/libother.so", lib_other_pub);

    // `bootstrap_from_stack` extracts Publisher A's `subject_raw` directly from `/apps/acme/acme_app`.
    let mut live = bootstrap_live_linker_via_auxv(
        backend,
        pki.verifier(),
        "/apps/acme/acme_app",
        &main_t3_a,
        TrustTier::Tier3VerifiedApp,
        ElfVerifyPolicy::Enforcing,
        1,
    );
    assert_eq!(
        live.sig_config().process_publisher_der.as_deref(),
        Some(pki.leaf3_a_cert.subject_raw.as_slice())
    );

    let h_sys = live.c_dlopen(Some("libsys.so"), RTLD_NOW);
    assert_ne!(h_sys, 0);
    assert_eq!(
        live.dso_trust_tier(DsoHandle(h_sys as u32)),
        Some(TrustTier::Tier2System)
    );

    let h_same = live.c_dlopen(Some("libacme_core.so"), RTLD_NOW);
    assert_ne!(h_same, 0);
    assert_eq!(
        live.dso_trust_tier(DsoHandle(h_same as u32)),
        Some(TrustTier::Tier3VerifiedApp)
    );

    let h_other = live.c_dlopen(Some("libother.so"), RTLD_NOW);
    assert_eq!(h_other, 0);
    let err_msg = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_msg.contains("cross-publisher"),
        "expected cross-publisher rejection, got: {err_msg}"
    );
}

#[test]
fn rejects_one_bit_dso_tamper_sig_tamper_and_corrupt_envelope_even_in_dev_mode() {
    let pki = PkiFixture::build("tamper");
    let raw = build_minimal_dso("libt.so", "t_fn", 0);
    let signed = pki.sign_elf_section(&raw, TrustTier::Tier2System as u32, "leaf2", &pki.leaf2_der);

    // 1. Flip 1 bit inside PT_LOAD RX code area
    let mut text_tampered = signed.clone();
    text_tampered[0x1100] ^= 0x01;

    // 2. Flip 1 bit inside the trailing DER signature inside `.dinoforge.sig`
    let ElfSigLocation::Section { offset, size } =
        find_elf64_signature(&signed).unwrap().unwrap().0
    else {
        panic!("expected section");
    };
    let mut sig_tampered = signed.clone();
    let sig_byte_off = offset + size - 24;
    sig_tampered[sig_byte_off] ^= 0x01;

    // 3. Corrupt `.dinoforge.sig` magic
    let mut bad_magic = signed.clone();
    bad_magic[offset] ^= 0x40;

    for policy in [ElfVerifyPolicy::Enforcing, ElfVerifyPolicy::UnlockedDev] {
        let mut cfg = match policy {
            ElfVerifyPolicy::Enforcing => DsoVerifyConfig::enforcing(TrustTier::Tier2System),
            ElfVerifyPolicy::UnlockedDev => {
                DsoVerifyConfig::unlocked_dev(TrustTier::UnlockedDevSandbox)
            }
        };
        cfg = cfg.with_custom_verifier(pki.verifier()).with_clock(pki.clock);

        let err1 = verify_elf64_dso_bytes(&text_tampered, &cfg).unwrap_err();
        assert!(
            matches!(err1, DsoSigError::Pki(PkiError::InvalidSignature(_))),
            "expected InvalidSignature for 1-bit PT_LOAD tamper under {policy:?}, got {err1:?}"
        );

        let err2 = verify_elf64_dso_bytes(&sig_tampered, &cfg).unwrap_err();
        assert!(
            matches!(err2, DsoSigError::Pki(PkiError::InvalidSignature(_))),
            "expected InvalidSignature for 1-bit sig tamper under {policy:?}, got {err2:?}"
        );

        let err3 = verify_elf64_dso_bytes(&bad_magic, &cfg).unwrap_err();
        assert!(
            matches!(err3, DsoSigError::MalformedEnvelope(_)),
            "expected MalformedEnvelope under {policy:?}, got {err3:?}"
        );
    }
}

#[test]
fn crl_revocation_blocks_dlopen_both_via_config_and_live_etc_crl_path() {
    let pki = PkiFixture::build("crl_revoked");
    let lib_rev_raw = build_minimal_dso("librevoked.so", "rev_fn", 0);
    let lib_rev = pki.sign_elf_section(
        &lib_rev_raw,
        TrustTier::Tier3VerifiedApp as u32,
        "leaf3_rev",
        &pki.leaf3_rev_der,
    );

    // 1. Direct config CRL check
    let cfg_no_crl = DsoVerifyConfig::enforcing(TrustTier::Tier3VerifiedApp)
        .with_custom_verifier(pki.verifier())
        .with_clock(pki.clock)
        .with_publisher(
            X509Certificate::from_der(&pki.leaf3_rev_der)
                .unwrap()
                .subject_raw,
            Some("Compromised App Publisher".into()),
        );
    assert!(verify_elf64_dso_bytes(&lib_rev, &cfg_no_crl).is_ok());

    let mut cfg_with_crl = cfg_no_crl;
    cfg_with_crl.add_crl_blob(pki.crl_pem.clone());
    assert!(matches!(
        verify_elf64_dso_bytes(&lib_rev, &cfg_with_crl),
        Err(DsoSigError::Pki(PkiError::CertificateRevoked { .. }))
    ));

    // 2. LiveLinker automatically loading `/config/certs/crl.pem` during bootstrap_from_stack
    let main_t3 = pki.sign_elf_section(
        &build_minimal_dso("app", "main", 0),
        TrustTier::Tier3VerifiedApp as u32,
        "leaf3_a",
        &pki.leaf3_a_der,
    );
    let mut backend = SigMockBackend::new(pki.clock);
    backend.insert_file("/apps/acme/app", main_t3.clone());
    backend.insert_file("/config/certs/crl.pem", pki.crl_pem.clone());
    backend.insert_file("/lib/librevoked.so", lib_rev);

    let mut live = bootstrap_live_linker_via_auxv(
        backend,
        pki.verifier(),
        "/apps/acme/app",
        &main_t3,
        TrustTier::Tier3VerifiedApp,
        ElfVerifyPolicy::Enforcing,
        1,
    );
    let h = live.c_dlopen(Some("librevoked.so"), RTLD_NOW);
    assert_eq!(h, 0);
    let err_msg = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_msg.contains("revoked"),
        "expected revoked cert dlerror, got: {err_msg}"
    );
}

#[test]
fn tier4_tls_cert_forbidden_on_dso_in_enforcing_and_dev_mode() {
    let pki = PkiFixture::build("t4_forbid");
    let dso_t4 = pki.sign_elf_section(
        &build_minimal_dso("libtls.so", "tls_fn", 0),
        TrustTier::Tier3VerifiedApp as u32,
        "leaf4",
        &pki.leaf4_tls_der,
    );

    for cfg in [
        DsoVerifyConfig::enforcing(TrustTier::Tier3VerifiedApp)
            .with_custom_verifier(pki.verifier_with_tier4_for_negative_test())
            .with_clock(pki.clock),
        DsoVerifyConfig::unlocked_dev(TrustTier::UnlockedDevSandbox)
            .with_custom_verifier(pki.verifier_with_tier4_for_negative_test())
            .with_clock(pki.clock),
    ] {
        assert!(matches!(
            verify_elf64_dso_bytes(&dso_t4, &cfg),
            Err(DsoSigError::Tier4TlsForbidden)
        ));
    }
}

#[test]
fn developer_mode_sandbox_allows_unsigned_local_so_but_enforces_tier2_system_still_requires_sig() {
    let pki = PkiFixture::build("dev_sandbox");
    let unsigned_local = build_minimal_dso("libdevlocal.so", "dev_fn", 0);
    let main_unsigned = build_minimal_dso("dev_bin", "main", 0);

    // 1. UnlockedDev + UnlockedDevSandbox process: unsigned local `.so` allowed with verified=false
    let mut backend = SigMockBackend::new(pki.clock);
    backend.insert_file("/lib/libdevlocal.so", unsigned_local.clone());
    let mut live_dev = bootstrap_live_linker_via_auxv(
        backend,
        pki.verifier(),
        "/tmp/dev_bin",
        &main_unsigned,
        TrustTier::UnlockedDevSandbox,
        ElfVerifyPolicy::UnlockedDev,
        0,
    );
    let h = live_dev.c_dlopen(Some("libdevlocal.so"), RTLD_NOW);
    if h == 0 {
        let err = unsafe { std::ffi::CStr::from_ptr(live_dev.c_dlerror() as *const i8) }
            .to_string_lossy()
            .into_owned();
        panic!("c_dlopen(libdevlocal.so) failed: {err}");
    }
    let att = live_dev.dso_attestation(DsoHandle(h as u32)).unwrap();
    assert_eq!(att.trust_tier, TrustTier::UnlockedDevSandbox);
    assert!(!att.verified);

    // 2. Even if policy=UnlockedDev, a Tier-2 system process MUST NOT load unsigned `.so`
    let cfg_t2_dev = DsoVerifyConfig::unlocked_dev(TrustTier::Tier2System)
        .with_custom_verifier(pki.verifier())
        .with_clock(pki.clock);
    assert!(matches!(
        verify_elf64_dso_bytes(&unsigned_local, &cfg_t2_dev),
        Err(DsoSigError::MissingSignature)
    ));
}

#[test]
fn streaming_64kib_and_bytes_verify_agree_across_section_and_eof_trailer() {
    let pki = PkiFixture::build("stream_agree");
    // Build DSO with 20 extra RX pages (88 KiB > 64 KiB stream chunk) to exercise multi-chunk SHA-384
    let large_raw = build_minimal_dso("liblarge.so", "large_fn", 20);
    let sec_signed = pki.sign_elf_section(
        &large_raw,
        TrustTier::Tier2System as u32,
        "leaf2",
        &pki.leaf2_der,
    );
    let eof_signed = pki.sign_elf_trailer(
        &large_raw,
        TrustTier::Tier2System as u32,
        "leaf2",
        &pki.leaf2_der,
    );

    let cfg = DsoVerifyConfig::enforcing(TrustTier::Tier2System)
        .with_custom_verifier(pki.verifier())
        .with_clock(pki.clock);

    for elf in [&sec_signed, &eof_signed] {
        let a_bytes = verify_elf64_dso_bytes(elf, &cfg).unwrap();
        let hdr_len = elf.len().min(4096);
        let a_stream = verify_elf64_dso_stream(
            elf.len() as u64,
            &elf[..hdr_len],
            |off, buf| {
                let s = off as usize;
                let n = (elf.len() - s).min(buf.len());
                buf[..n].copy_from_slice(&elf[s..s + n]);
                Ok(n)
            },
            &cfg,
        )
        .unwrap();
        assert_eq!(a_bytes, a_stream);
        assert_eq!(a_stream.trust_tier, TrustTier::Tier2System);
        assert!(a_stream.verified);
    }
}

#[test]
fn dlopen_surfaces_consent_pending_and_sandbox_perm_errors_instead_of_not_found() {
    let pki = PkiFixture::build("dlopen_errnos");
    let main_unsigned = build_minimal_dso("dev_bin", "main", 0);
    let fallback_dso = build_minimal_dso("libfallback.so", "fb_fn", 0);

    let mut backend = SigMockBackend::new(pki.clock);
    // Simulate `-EAGAIN` (-11) pending consent on `/apps/firefox/libnspr4.so`
    backend.insert_open_error("/apps/firefox/libnspr4.so", -11);
    // Simulate `-EPERM` (-1) and `-EACCES` (-13) sandbox rejections
    backend.insert_open_error("/apps/firefox/libxul.so", -1);
    backend.insert_open_error("/apps/other/libsecret.so", -13);
    // Bare soname search should skip an `-EPERM` candidate (`/lib`) and load from `/usr/lib`
    backend.insert_open_error("/lib/libfallback.so", -1);
    backend.insert_file("/usr/lib/libfallback.so", fallback_dso);

    let mut live = bootstrap_live_linker_via_auxv(
        backend,
        pki.verifier(),
        "/tmp/dev_bin",
        &main_unsigned,
        TrustTier::UnlockedDevSandbox,
        ElfVerifyPolicy::UnlockedDev,
        0,
    );

    assert_eq!(
        live.c_dlopen(Some("/apps/firefox/libnspr4.so"), RTLD_NOW),
        0
    );
    let err_again = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_again.contains("consent") && err_again.contains("EAGAIN"),
        "expected EAGAIN consent error, got: {err_again}"
    );

    assert_eq!(live.c_dlopen(Some("/apps/firefox/libxul.so"), RTLD_NOW), 0);
    let err_perm = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_perm.contains("sandbox") && err_perm.contains("EPERM/EACCES"),
        "expected EPERM sandbox error, got: {err_perm}"
    );

    assert_eq!(
        live.c_dlopen(Some("/apps/other/libsecret.so"), RTLD_NOW),
        0
    );
    let err_acces = unsafe { std::ffi::CStr::from_ptr(live.c_dlerror() as *const i8) }
        .to_string_lossy()
        .into_owned();
    assert!(
        err_acces.contains("sandbox") && err_acces.contains("EPERM/EACCES"),
        "expected EACCES sandbox error, got: {err_acces}"
    );

    // Search-path fallback still succeeds even when `/lib/libfallback.so` returned -EPERM
    let h_fb = live.c_dlopen(Some("libfallback.so"), RTLD_NOW);
    assert_ne!(h_fb, 0);
}

#[test]
fn large_midsize_dsos_over_64kib_respect_kernel_max_io_chunk_and_unsigned_fastpath() {
    let pki = PkiFixture::build("max_io_chunk");
    let main_unsigned = build_minimal_dso("node_like", "main", 0);
    // ~240 KiB (> 16 KiB hdr_prefix, > 64 KiB kernel MAX_IO_CHUNK, <= 2 MiB)
    let large_unsigned = build_minimal_dso("libuv_like.so", "uv_loop_init", 56);
    let large_trailer_signed = pki.sign_elf_trailer(
        &large_unsigned,
        TrustTier::Tier2System as u32,
        "leaf2",
        &pki.leaf2_der,
    );

    let mut backend = SigMockBackend::new(pki.clock);
    backend.insert_file("/lib/libuv_like.so", large_unsigned);
    backend.insert_file("/lib/libuv_signed.so", large_trailer_signed);

    let mut live = bootstrap_live_linker_via_auxv(
        backend,
        pki.verifier(),
        "/bin/node_like",
        &main_unsigned,
        TrustTier::UnlockedDevSandbox,
        ElfVerifyPolicy::UnlockedDev,
        0,
    );

    let h_unsig = live.c_dlopen(Some("libuv_like.so"), RTLD_NOW);
    assert_ne!(
        h_unsig, 0,
        "unsigned 240 KiB DSO should bypass full-body read and pass MAX_IO_CHUNK"
    );
    let h_signed = live.c_dlopen(Some("libuv_signed.so"), RTLD_NOW);
    assert_ne!(
        h_signed, 0,
        "non-digest signed 240 KiB DSO should chunk <= 32 KiB under MAX_IO_CHUNK"
    );
    assert_eq!(
        live.dso_trust_tier(DsoHandle(h_signed as u32)),
        Some(TrustTier::Tier2System)
    );
}
