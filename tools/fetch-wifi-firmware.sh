#!/usr/bin/env bash
# fetch-wifi-firmware.sh — Download official upstream Linux `linux-firmware` Wi-Fi 5/6/6E/7/8
# firmware blobs for all 6 vendor families supported by `drv-wifi-universal`:
#   Intel (`iwlwifi`), Qualcomm Atheros (`ath10k`/`ath11k`/`ath12k`/`wcn6450`),
#   MediaTek (`mt7921`/`mt7922`/`mt7925`/`mt7996`), Realtek (`rtw88`/`rtw89`),
#   Broadcom (`brcmfmac`), and Marvell/NXP (`mwifiex`/`nxpwifi`).
#
# Usage:
#   ./tools/fetch-wifi-firmware.sh [--all | --intel | --qcom | --mediatek | --realtek | --broadcom | --marvell] [--force] [--out DIR]
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BASE_URL="https://git.kernel.org/pub/scm/linux/kernel/git/firmware/linux-firmware.git/plain"
OUT_DIR="${REPO_ROOT}/firmware/wifi"
FORCE=0
SELECTED=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --all)      SELECTED=(intel qcom mediatek realtek broadcom marvell); shift ;;
        --intel)    SELECTED+=(intel); shift ;;
        --qcom)     SELECTED+=(qcom); shift ;;
        --mediatek) SELECTED+=(mediatek); shift ;;
        --realtek)  SELECTED+=(realtek); shift ;;
        --broadcom) SELECTED+=(broadcom); shift ;;
        --marvell)  SELECTED+=(marvell); shift ;;
        --force)    FORCE=1; shift ;;
        --out)      OUT_DIR="$2"; shift 2 ;;
        -h|--help)  sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *)          echo "error: unknown option '$1'" >&2; exit 1 ;;
    esac
done

if [[ ${#SELECTED[@]} -eq 0 ]]; then
    SELECTED=(intel qcom mediatek realtek broadcom marvell)
fi

# Format: "<local_subpath>|<upstream_linux_firmware_path>"
ENTRIES=()
for vendor in "${SELECTED[@]}"; do
    case "$vendor" in
        intel)
            ENTRIES+=(
                "intel/iwlwifi-9260-th-b0-jf-b0-46.ucode|iwlwifi-9260-th-b0-jf-b0-46.ucode"
                "intel/iwlwifi-cc-a0-77.ucode|iwlwifi-cc-a0-77.ucode"
                "intel/iwlwifi-ty-a0-gf-a0-89.ucode|iwlwifi-ty-a0-gf-a0-89.ucode"
                "intel/iwlwifi-gl-c0-fm-c0-92.ucode|iwlwifi-gl-c0-fm-c0-92.ucode"
            ) ;;
        qcom)
            ENTRIES+=(
                "qcom/ath10k-qca6174-hw3.0-firmware-6.bin|ath10k/QCA6174/hw3.0/firmware-6.bin"
                "qcom/ath11k-wcn6855-hw2.0-amss.bin|ath11k/WCN6855/hw2.0/amss.bin"
                "qcom/wcn6450-amss.bin|ath11k/WCN6450/hw1.0/amss.bin"
                "qcom/ath12k-wcn7850-hw2.0-amss.bin|ath12k/WCN7850/hw2.0/amss.bin"
            ) ;;
        mediatek)
            ENTRIES+=(
                "mediatek/WIFI_RAM_CODE_MT7922_1.bin|mediatek/WIFI_RAM_CODE_MT7922_1.bin"
                "mediatek/WIFI_RAM_CODE_MT7925_1_1.bin|mediatek/mt7925/WIFI_RAM_CODE_MT7925_1_1.bin"
            ) ;;
        realtek)
            ENTRIES+=(
                "realtek/rtw8822c_fw.bin|rtw88/rtw8822c_fw.bin"
                "realtek/rtw8852c_fw.bin|rtw89/rtw8852c_fw.bin"
                "realtek/rtw8922a_fw.bin|rtw89/rtw8922a_fw.bin"
            ) ;;
        broadcom)
            ENTRIES+=(
                "broadcom/brcmfmac4350-pcie.bin|brcm/brcmfmac4350-pcie.bin"
            ) ;;
        marvell)
            ENTRIES+=(
                "marvell/pcie8997_combo_v4.bin|mrvl/pcie8997_combo_v4.bin"
                "marvell/pcieuart9098_combo_v1.bin|mrvl/pcieuart9098_combo_v1.bin"
            ) ;;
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

DOWNLOADED=0; SKIPPED=0; FAILED=0
echo "[fetch-wifi-firmware] Vendors: ${SELECTED[*]}"
echo "[fetch-wifi-firmware] Target:  ${OUT_DIR}"

for item in "${ENTRIES[@]}"; do
    local_rel="${item%%|*}"
    remote_rel="${item#*|}"
    dest="${OUT_DIR}/${local_rel}"
    mkdir -p "$(dirname "$dest")"
    if [[ -f "$dest" && "$FORCE" -eq 0 ]]; then
        SKIPPED=$((SKIPPED + 1))
        continue
    fi
    url="${BASE_URL}/${remote_rel}"
    tmp="${dest}.tmp.$$"
    printf "  fetching %-48s ... " "$local_rel"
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

echo "[fetch-wifi-firmware] Done: downloaded=${DOWNLOADED}, skipped=${SKIPPED}, failed=${FAILED}"
[[ "$FAILED" -eq 0 ]]
