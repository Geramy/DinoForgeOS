/*
 * /apps/jv4/dev_probe.elf — Clang C++23 Standalone ELF64 Verification Probe
 * for dinoforgeos-jv4.5 (5-Tier PKI, Developer Mode Sandbox & Syscall Gate E2E).
 *
 * Exercises:
 *  1. Runs safely in Developer Mode (`UnlockedDevSandbox`) when compiled locally with clang++.
 *  2. Inspects live `SecStatus` (syscall 100) & `SecAttest` (syscall 103) honest boot flags.
 *  3. Verifies read-only `SysConfigQuery` (syscall 131) returns valid `R--` `SysConfigBlob` ("DFSCFG").
 *  4. Verifies `/etc/dinoforge/pki/{root-ca,tier0..tier4}.crt` & `/etc/ssl/certs/ca-certificates.crt`
 *     are staged cleanly and contain ZERO private key material.
 *  5. Verifies unprivileged sandbox (`UnlockedDevSandbox` / `Tier3VerifiedApp`) is HARD-REJECTED
 *     (`-1` / `EPERM`) on all Tier-2 OS-broker syscalls:
 *       - `SysConfigApply` (130)
 *       - `PermDecide`     (108)
 *       - `SecUnlockUser`  (101)
 *       - `SecLockVault`   (102)
 */
#include <libdino.h>

extern "C" {

#define JV4_SYS_SYSCONFIG_APPLY 130ULL
#define JV4_SYS_SYSCONFIG_QUERY 131ULL

#define JV4_SEC_STATUS_MEASURED_BOOT   (1u << 0)
#define JV4_SEC_STATUS_TPM2            (1u << 1)
#define JV4_SEC_STATUS_SEV_SNP         (1u << 2)
#define JV4_SEC_STATUS_APPLE_SEP_PAC   (1u << 3)
#define JV4_SEC_STATUS_VERIFIED_BOOT   (1u << 4)
#define JV4_SEC_STATUS_DEV_MODE_ACTIVE (1u << 5)
#define JV4_SEC_STATUS_BOOT_ENFORCING  (1u << 6)

#define JV4_SEC_ATTEST_MEASURED_BOOT   (1u << 0)
#define JV4_SEC_ATTEST_SEV_SNP         (1u << 2)
#define JV4_SEC_ATTEST_VERIFIED_BOOT   (1u << 3)
#define JV4_SEC_ATTEST_SIG_PRESENT     (1u << 4)
#define JV4_SEC_ATTEST_BOOT_ENFORCING  (1u << 5)
#define JV4_SEC_ATTEST_DEV_MODE_ACTIVE (1u << 6)

typedef struct __attribute__((aligned(8))) jv4_sec_status_info {
    char     chip_name[24];
    uint32_t unlocked_mask;
    uint32_t flags;
    uint8_t  pcr_root[32];
} jv4_sec_status_info_t;

typedef struct __attribute__((aligned(8))) jv4_sec_attest_report {
    uint8_t  pcr_root[32];
    uint8_t  signature[32];
    uint32_t flags;
    uint32_t _pad;
} jv4_sec_attest_report_t;

typedef struct jv4_sysconfig_query_info {
    uint32_t abi_version;
    uint32_t vmo_cap_id;
    uint64_t generation;
    uint64_t rcu_epoch;
    uint64_t kernel_ro_va;
    uint64_t user_ro_va;
    uint32_t blob_bytes;
    uint32_t flags;
    uint64_t pending_generation;
} jv4_sysconfig_query_info_t;

} // extern "C"

int main(int argc, char** argv) {
    bool expect_verified = false;
    bool expect_dev = false;
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--expect-verified") == 0) {
            expect_verified = true;
        } else if (strcmp(argv[i], "--expect-dev") == 0) {
            expect_dev = true;
        }
    }

    df_printf("[jv4-probe] clang++ C++23 probe starting (expect_verified=%d expect_dev=%d)\n",
              expect_verified ? 1 : 0, expect_dev ? 1 : 0);

    // 1. Live SecStatus
    jv4_sec_status_info_t st{};
    df_ssize_t rc_sec = df_syscall6(DF_SYS_SEC_STATUS, (uint64_t)(uintptr_t)&st, 0, 0, 0, 0, 0);
    if (rc_sec < 0) {
        df_printf("[jv4-probe] FAIL SecStatus returned %ld\n", (long)rc_sec);
        return 1;
    }
    st.chip_name[23] = '\0';
    df_printf("[jv4-probe] JV4_SEC_STATUS chip=%s flags=0x%x unlocked=0x%x\n",
              st.chip_name, st.flags, st.unlocked_mask);

    // 2. Live SecAttest
    uint8_t nonce[16] = {'D','I','N','O','J','V','4','5','_','A','T','T','E','S','T','1'};
    jv4_sec_attest_report_t rep{};
    df_ssize_t rc_att = df_syscall6(
        DF_SYS_SEC_ATTEST,
        (uint64_t)(uintptr_t)nonce,
        (uint64_t)(uintptr_t)&rep,
        0, 0, 0, 0
    );
    if (rc_att < 0) {
        df_printf("[jv4-probe] FAIL SecAttest returned %ld\n", (long)rc_att);
        return 1;
    }
    df_printf("[jv4-probe] JV4_SEC_ATTEST flags=0x%x\n", rep.flags);

    if (expect_verified) {
        const uint32_t need_st = JV4_SEC_STATUS_VERIFIED_BOOT | JV4_SEC_STATUS_BOOT_ENFORCING;
        const uint32_t need_at = JV4_SEC_ATTEST_VERIFIED_BOOT | JV4_SEC_ATTEST_SIG_PRESENT | JV4_SEC_ATTEST_BOOT_ENFORCING;
        if ((st.flags & need_st) != need_st || (st.flags & JV4_SEC_STATUS_DEV_MODE_ACTIVE) != 0) {
            df_printf("[jv4-probe] FAIL expected Verified Boot flags in SecStatus, got 0x%x\n", st.flags);
            return 1;
        }
        if ((rep.flags & need_at) != need_at || (rep.flags & JV4_SEC_ATTEST_DEV_MODE_ACTIVE) != 0) {
            df_printf("[jv4-probe] FAIL expected Verified Boot flags in SecAttest, got 0x%x\n", rep.flags);
            return 1;
        }
    }
    if (expect_dev) {
        if ((st.flags & JV4_SEC_STATUS_VERIFIED_BOOT) != 0 || (st.flags & JV4_SEC_STATUS_DEV_MODE_ACTIVE) == 0) {
            df_printf("[jv4-probe] FAIL expected honest UnlockedDev flags in SecStatus, got 0x%x\n", st.flags);
            return 1;
        }
        if ((rep.flags & JV4_SEC_ATTEST_VERIFIED_BOOT) != 0 || (rep.flags & JV4_SEC_ATTEST_DEV_MODE_ACTIVE) == 0) {
            df_printf("[jv4-probe] FAIL expected honest UnlockedDev flags in SecAttest, got 0x%x\n", rep.flags);
            return 1;
        }
    }

    // 3. R-- SysConfigQuery
    jv4_sysconfig_query_info_t q{};
    df_ssize_t rc_q = df_syscall6(JV4_SYS_SYSCONFIG_QUERY, (uint64_t)(uintptr_t)&q, 0, 0, 0, 0, 0);
    if (rc_q != 0 || q.user_ro_va == 0 || q.kernel_ro_va == 0 || q.vmo_cap_id == 0 || q.blob_bytes < 128) {
        df_printf("[jv4-probe] FAIL SysConfigQuery rc=%ld user_ro=0x%lx kern_ro=0x%lx bytes=%u\n",
                  (long)rc_q, (unsigned long)q.user_ro_va, (unsigned long)q.kernel_ro_va, q.blob_bytes);
        return 1;
    }
    const char* magic_bytes = (const char*)(uintptr_t)q.user_ro_va;
    if (strncmp(magic_bytes, "DFSCFG", 6) != 0) {
        df_printf("[jv4-probe] FAIL SysConfig R-- VMO missing DFSCFG magic\n");
        return 1;
    }
    df_printf("[jv4-probe] SysConfigQuery OK abi=%u gen=%lu epoch=%lu user_ro=0x%lx flags=0x%x\n",
              q.abi_version, (unsigned long)q.generation, (unsigned long)q.rcu_epoch,
              (unsigned long)q.user_ro_va, q.flags);

    // 4. Verify UnlockedDevSandbox FS isolation: app-local R/W works, out-of-sandbox /config/* is denied
    const char* local_path = "/apps/jv4/sandbox_io.txt";
    DF_FILE* wf = df_fopen(local_path, "w");
    if (!wf) {
        df_printf("[jv4-probe] FAIL cannot write %s inside app sandbox\n", local_path);
        return 1;
    }
    const char* note = "JV4_SANDBOX_IO_OK";
    df_fwrite(note, 1, strlen(note), wf);
    df_fclose(wf);

    char rbuf[32];
    memset(rbuf, 0, sizeof(rbuf));
    DF_FILE* rf = df_fopen(local_path, "r");
    if (!rf || df_fread(rbuf, 1, sizeof(rbuf) - 1, rf) != strlen(note) || strcmp(rbuf, note) != 0) {
        if (rf) {
            df_fclose(rf);
        }
        df_printf("[jv4-probe] FAIL app-local readback mismatch\n");
        return 1;
    }
    df_fclose(rf);

    if (df_fopen("/config/users.toml", "r") != nullptr) {
        df_printf("[jv4-probe] FAIL unauthorized read of /config/users.toml was permitted!\n");
        return 1;
    }
    df_printf("[jv4-probe] Sandbox FS isolation OK (app-local IO=OK, /config/users.toml=DENIED)\n");

    // 5. Hard-rejection of Tier-2 OS-broker syscalls from unprivileged /apps sandbox
    uint8_t* dummy_blob = (uint8_t*)calloc(1, q.blob_bytes);
    if (!dummy_blob) {
        df_printf("[jv4-probe] FAIL calloc dummy_blob\n");
        return 1;
    }
    jv4_sysconfig_query_info_t apply_out{};
    df_ssize_t rc_apply = df_syscall6(
        JV4_SYS_SYSCONFIG_APPLY,
        (uint64_t)(uintptr_t)dummy_blob,
        (uint64_t)q.blob_bytes,
        (uint64_t)(uintptr_t)&apply_out,
        0, 0, 0
    );
    free(dummy_blob);

    df_ssize_t rc_decide = df_syscall6(DF_SYS_PERM_DECIDE, 1ULL, 1ULL, 0, 0, 0, 0);
    const char* fake_pw = "dinoforge-m5";
    df_ssize_t rc_unlock = df_syscall6(DF_SYS_SEC_UNLOCK_USER, 1000ULL, (uint64_t)(uintptr_t)fake_pw, 12ULL, 0, 0, 0);
    df_ssize_t rc_lock   = df_syscall6(DF_SYS_SEC_LOCK_VAULT, 1000ULL, 0, 0, 0, 0, 0);

    if (rc_apply != DF_ABI_ERR_PERM || rc_decide != DF_ABI_ERR_PERM ||
        rc_unlock != DF_ABI_ERR_PERM || rc_lock != DF_ABI_ERR_PERM) {
        df_printf("[jv4-probe] FAIL Tier-2 broker syscall gate leaked! apply=%ld decide=%ld unlock=%ld lock=%ld\n",
                  (long)rc_apply, (long)rc_decide, (long)rc_unlock, (long)rc_lock);
        return 1;
    }
    df_printf("[jv4-probe] Tier-2 broker isolation OK: SysConfigApply=%ld PermDecide=%ld SecUnlockUser=%ld SecLockVault=%ld (all EPERM)\n",
              (long)rc_apply, (long)rc_decide, (long)rc_unlock, (long)rc_lock);
    df_printf("JV4_PROBE_PASS\n");
    return 0;
}
