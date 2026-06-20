#!/bin/bash

CONTAINER="$1"
ASSET_PRIORITY="${2:-10}"
EXTERNAL_IP="${3:-false}"

REPORT_DIR="./reports/runtime"

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

REPORT_FILE="$REPORT_DIR/runtime_report_${CONTAINER}_${TIMESTAMP}.txt"

RESULT_JSON="$REPORT_DIR/runtime_result_${CONTAINER}_${TIMESTAMP}.json"

mkdir -p "$REPORT_DIR"

FLAG_SCORE_SUM=0
FLAG_COUNT=0
CH_SCORE_SUM=0
CH_COUNT=0
MEDIUM_COUNT=0

if [ -z "$CONTAINER" ]; then
    echo "Usage: $0 <container_name>"
    exit 1
fi

if ! command -v jq >/dev/null 2>&1; then
    echo "Error: jq is required."
    exit 1
fi

INSPECT=$(docker inspect "$CONTAINER" 2>/dev/null)

if [ $? -ne 0 ]; then
    echo "Error: Container '$CONTAINER' not found."
    exit 1
fi

# ==========================================================
# SCORING CONFIG
# ==========================================================

declare -a CRITICAL
declare -a HIGH
declare -a MEDIUM

critical() {
    CRITICAL+=("$1")

    SCORE=$((100 * ASSET_PRIORITY))

    if [ "$EXTERNAL_IP" = "true" ]; then
        SCORE=$((SCORE + 200))
    fi

    [ $SCORE -gt 1000 ] && SCORE=1000

    CH_SCORE_SUM=$((CH_SCORE_SUM + SCORE))
	CH_COUNT=$((CH_COUNT + 1))
}

high() {
    HIGH+=("$1")

    SCORE=$((60 * ASSET_PRIORITY))

    if [ "$EXTERNAL_IP" = "true" ]; then
        SCORE=$((SCORE + 200))
    fi

    [ $SCORE -gt 1000 ] && SCORE=1000

    CH_SCORE_SUM=$((CH_SCORE_SUM + SCORE))
	CH_COUNT=$((CH_COUNT + 1))
}

medium() {
    MEDIUM+=("$1")
    MEDIUM_COUNT=$((MEDIUM_COUNT + 1))
}

# ==========================================================
# CRITICAL
# ==========================================================

[[ $(echo "$INSPECT" | jq -r '.[0].HostConfig.Privileged') == "true" ]] &&
critical "RT-001 Privileged Container"

echo "$INSPECT" | jq -e \
'.[0].Mounts[]? | select(.Source=="/var/run/docker.sock")' \
>/dev/null && critical "RT-002 Docker Socket Mounted"

echo "$INSPECT" | jq -e \
'.[0].Mounts[]? | select(.Source=="/")' \
>/dev/null && critical "RT-003 Host Root Filesystem Mounted"

echo "$INSPECT" | jq -e \
'.[0].HostConfig.CapAdd[]? | select(.=="ALL")' \
>/dev/null && critical "RT-004 Capability ALL Granted"

echo "$INSPECT" | jq -e \
'.[0].HostConfig.CapAdd[]? | select(.=="SYS_ADMIN")' \
>/dev/null && critical "RT-005 SYS_ADMIN Capability Granted"

[[ $(echo "$INSPECT" | jq -r '.[0].HostConfig.UsernsMode') == "host" ]] &&
critical "RT-006 Host User Namespace"

for DIR in /etc /root /boot /var/lib/docker
do
    echo "$INSPECT" | jq -e --arg d "$DIR" \
    '.[0].Mounts[]? | select(.Source==$d)' \
    >/dev/null &&
    critical "RT-007 Sensitive Host Directory Mounted ($DIR)"
done

for DEV in /dev/sda /dev/sdb /dev/mem /dev/kmem /dev/kmsg
do
    echo "$INSPECT" | grep -q "$DEV" &&
    critical "RT-008 Mounted Device ($DEV)"
done

echo "$INSPECT" | grep -Eiq "containerd.sock|cri-dockerd.sock" &&
critical "RT-010 Container Runtime Socket Mounted"

echo "$INSPECT" | grep -Eiq "/var/lib/kubelet|/etc/kubernetes" &&
critical "RT-011 Kubernetes Credentials Mounted"

# ==========================================================
# HIGH
# ==========================================================

[[ $(echo "$INSPECT" | jq -r '.[0].HostConfig.NetworkMode') == "host" ]] &&
high "RT-101 Host Network"

[[ $(echo "$INSPECT" | jq -r '.[0].HostConfig.PidMode') == "host" ]] &&
high "RT-102 Host PID Namespace"

[[ $(echo "$INSPECT" | jq -r '.[0].HostConfig.IpcMode') == "host" ]] &&
high "RT-103 Host IPC Namespace"

echo "$INSPECT" | grep -qi "seccomp=unconfined" &&
high "RT-104 Seccomp Disabled"

echo "$INSPECT" | grep -qi "apparmor=unconfined" &&
high "RT-105 AppArmor Disabled"

echo "$INSPECT" | grep -qi "label=disable" &&
high "RT-106 SELinux Disabled"

for CAP in NET_ADMIN NET_RAW SYS_PTRACE
do
    echo "$INSPECT" | jq -e --arg c "$CAP" \
    '.[0].HostConfig.CapAdd[]? | select(.==$c)' \
    >/dev/null &&
    high "RT-10X Capability Granted ($CAP)"
done

USER_CFG=$(echo "$INSPECT" | jq -r '.[0].Config.User')

if [ -z "$USER_CFG" ] || [ "$USER_CFG" = "root" ]; then
    high "RT-110 Running as Root"
fi

# ==========================================================
# MEDIUM
# ==========================================================

echo "$INSPECT" | grep -qi "no-new-privileges" ||
medium "RT-201 Missing no-new-privileges"

READONLY=$(echo "$INSPECT" | jq -r '.[0].HostConfig.ReadonlyRootfs // false')

[[ "$READONLY" != "true" ]] &&
medium "RT-202 Missing read-only root filesystem"

TMPFS_COUNT=$(echo "$INSPECT" | jq -r '.[0].HostConfig.Tmpfs // {} | length')

[[ "$TMPFS_COUNT" -eq 0 ]] &&
medium "RT-203 Missing tmpfs mount"

PIDS=$(echo "$INSPECT" | jq -r '.[0].HostConfig.PidsLimit // 0')

[[ "$PIDS" -le 0 ]] &&
medium "RT-204 Missing process limit"

MEMORY=$(echo "$INSPECT" | jq -r '.[0].HostConfig.Memory // 0')

[[ "$MEMORY" -eq 0 ]] &&
medium "RT-205 Missing memory limit"

CPU=$(echo "$INSPECT" | jq -r '.[0].HostConfig.NanoCpus // 0')

[[ "$CPU" -eq 0 ]] &&
medium "RT-206 Missing CPU limit"

echo "$INSPECT" | jq -e \
'.[0].HostConfig.CapDrop[]? | select(.=="ALL")' \
>/dev/null || medium "RT-207 Missing capability dropping"

# ==========================================================
# CONTAINER SCORE
# ==========================================================

if [ $CH_COUNT -eq 0 ]; then
    AVG_CH=0
else
    AVG_CH=$((CH_SCORE_SUM / CH_COUNT))
fi

MEDIUM_SCORE=$((MEDIUM_COUNT * 5))

FINAL_SCORE=$((AVG_CH + MEDIUM_SCORE))

if [ $FINAL_SCORE -gt 1000 ]; then
    FINAL_SCORE=1000
fi

if [ $FINAL_SCORE -ge 670 ]; then
    RISK="RED"
elif [ $FINAL_SCORE -ge 340 ]; then
    RISK="AMBER"
else
    RISK="GREEN"
fi

# ==========================================================
# REPORT
# ==========================================================
{
echo
echo "======================================="
echo " Docker Runtime Security Report"
echo "======================================="

echo
echo "Container Name             : $CONTAINER"

echo
echo "[CRITICAL]"
printf '%s\n' "${CRITICAL[@]}"

echo
echo "[HIGH]"
printf '%s\n' "${HIGH[@]}"

echo
echo "[MEDIUM]"
printf '%s\n' "${MEDIUM[@]}"

echo
echo "======================================="
echo " Risk Meter Calculation"
echo "======================================="

echo "Asset Priority              : $ASSET_PRIORITY"
echo "External IP                 : $EXTERNAL_IP"

echo "Critical Findings           : ${#CRITICAL[@]}"
echo "High Findings               : ${#HIGH[@]}"
echo "Medium Findings             : ${#MEDIUM[@]}"

echo "Flag Count                  : $FLAG_COUNT"
echo "Container Score             : $FINAL_SCORE"
echo "Risk Meter Level            : $RISK"
} | tee "$REPORT_FILE"