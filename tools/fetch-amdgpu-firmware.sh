#!/usr/bin/env bash
# fetch-amdgpu-firmware.sh — Download official upstream Linux `amdgpu` firmware blobs
# for ALL AMD RDNA (1/2/3/3.5/4) and CDNA (1/2/3/4: MI100/MI250X/MI300X/MI350X) families
# into `firmware/amdgpu/` so `forge/builder` automatically bundles real bare-metal firmware.
#
# Usage:
#   ./tools/fetch-amdgpu-firmware.sh [--all | --rdna | --cdna | --strix-halo | --rdna4 | --rdna3 | --rdna2 | --rdna1 | --cdna1 | --cdna2 | --cdna3 | --cdna4] [--force] [--out DIR]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE_URL="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain/amdgpu"
OUT_DIR="${REPO_ROOT}/firmware/amdgpu"
FORCE=0
SELECTED=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)         SELECTED=(rdna1 rdna2 rdna3 strix-halo rdna4 cdna1 cdna2 cdna3 cdna4); shift ;;
        --rdna)        SELECTED=(rdna1 rdna2 rdna3 strix-halo rdna4); shift ;;
        --cdna)        SELECTED=(cdna1 cdna2 cdna3 cdna4); shift ;;
        --strix-halo)  SELECTED+=(strix-halo); shift ;;
        --rdna4)       SELECTED+=(rdna4); shift ;;
        --rdna3)       SELECTED+=(rdna3); shift ;;
        --rdna2)       SELECTED+=(rdna2); shift ;;
        --rdna1)       SELECTED+=(rdna1); shift ;;
        --cdna1)       SELECTED+=(cdna1); shift ;;
        --cdna2)       SELECTED+=(cdna2); shift ;;
        --cdna3)       SELECTED+=(cdna3); shift ;;
        --cdna4)       SELECTED+=(cdna4); shift ;;
        --force)       FORCE=1; shift ;;
        --out)         OUT_DIR="$2"; shift 2 ;;
        -h|--help)     sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)             echo "error: unknown option '$1'" >&2; exit 1 ;;
    esac
done

if [[ ${#SELECTED[@]} -eq 0 ]]; then
    SELECTED=(strix-halo rdna4 cdna3 cdna4)
fi

BLOBS=()
for fam in "${SELECTED[@]}"; do
    case "$fam" in
        rdna1)
            BLOBS+=(navi10_pfp.bin navi10_me.bin navi10_mec.bin navi10_rlc.bin navi10_sdma.bin navi10_sos.bin) ;;
        rdna2)
            BLOBS+=(sienna_cichlid_pfp.bin sienna_cichlid_me.bin sienna_cichlid_mec.bin sienna_cichlid_rlc.bin sienna_cichlid_sdma.bin sienna_cichlid_sos.bin) ;;
        rdna3)
            BLOBS+=(gc_11_0_0_imu.bin gc_11_0_0_pfp.bin gc_11_0_0_me.bin gc_11_0_0_mec.bin gc_11_0_0_mes_2.bin gc_11_0_0_rlc.bin sdma_6_0_0.bin psp_13_0_0_sos.bin) ;;
        strix-halo)
            BLOBS+=(gc_11_5_1_imu.bin gc_11_5_1_pfp.bin gc_11_5_1_me.bin gc_11_5_1_mec.bin gc_11_5_1_mes1.bin gc_11_5_1_mes_2.bin gc_11_5_1_rlc.bin sdma_6_1_2.bin psp_14_0_0_ta.bin psp_14_0_0_toc.bin dcn_3_5_1_dmcub.bin) ;;
        rdna4)
            BLOBS+=(gc_12_0_1_imu.bin gc_12_0_1_pfp.bin gc_12_0_1_me.bin gc_12_0_1_mec.bin gc_12_0_1_mes1.bin gc_12_0_1_mes_2.bin gc_12_0_1_rlc.bin sdma_7_0_1.bin psp_14_0_3_sos.bin psp_14_0_3_ta.bin dcn_4_0_1_dmcub.bin) ;;
        cdna1)
            BLOBS+=(arcturus_mec.bin arcturus_rlc.bin arcturus_sdma.bin arcturus_sos.bin) ;;
        cdna2)
            BLOBS+=(aldebaran_mec.bin aldebaran_rlc.bin aldebaran_sdma.bin aldebaran_sos.bin) ;;
        cdna3)
            BLOBS+=(gc_9_4_3_mec.bin gc_9_4_3_rlc.bin sdma_4_4_2.bin psp_13_0_6_sos.bin psp_13_0_6_ta.bin) ;;
        cdna4)
            BLOBS+=(gc_9_5_0_mec.bin gc_9_5_0_rlc.bin sdma_4_4_5.bin psp_14_0_4_sos.bin psp_14_0_4_ta.bin) ;;
    esac
done

if command -v curl >/dev/null 2>&1; then
    DOWNLOADER="curl"
elif command -v wget >/dev/null 2>&1; then
    DOWNLOADER="wget"
else
    echo "error: neither curl nor wget found in PATH" >&2
    exit 1
fi

mkdir -p "$OUT_DIR"
DOWNLOADED=0; SKIPPED=0; FAILED=0

echo "[fetch-amdgpu-firmware] Families: ${SELECTED[*]}"
echo "[fetch-amdgpu-firmware] Target:   ${OUT_DIR}"

for blob in "${BLOBS[@]}"; do
    dest="${OUT_DIR}/${blob}"
    if [[ -f "$dest" && "$FORCE" -eq 0 ]]; then
        SKIPPED=$((SKIPPED + 1))
        continue
    fi
    url="${BASE_URL}/${blob}"
    tmp="${dest}.tmp.$$"
    printf "  fetching %-26s ... " "$blob"
    if [[ "$DOWNLOADER" == "curl" ]]; then
        if curl -fsSL --retry 3 --connect-timeout 15 "$url" -o "$tmp"; then
            mv "$tmp" "$dest"; echo "OK"; DOWNLOADED=$((DOWNLOADED + 1))
        else
            rm -f "$tmp"; echo "FAILED"; FAILED=$((FAILED + 1))
        fi
    else
        if wget -q --tries=3 --timeout=15 -O "$tmp" "$url"; then
            mv "$tmp" "$dest"; echo "OK"; DOWNLOADED=$((DOWNLOADED + 1))
        else
            rm -f "$tmp"; echo "FAILED"; FAILED=$((FAILED + 1))
        fi
    fi
done

echo "[fetch-amdgpu-firmware] Done: downloaded=${DOWNLOADED}, skipped=${SKIPPED}, failed=${FAILED}"
[[ "$FAILED" -eq 0 ]]
