#!/bin/bash
# ============================================================
# SCRIPT 1: IMAGE SECURITY SCANNER
# Docker Container Security Hardening Toolkit
#
# PHƯƠNG PHÁP TÍNH ĐIỂM:
#
# Bước 1 — CVE_NORM: Exponential CDF
#   CVE_NORM = 1 - e^(-λ × CVSS_AVG)
#   λ = 0.10 (tính từ anchor: CVSS_AVG=7.0 → CVE_NORM=0.50)
#   Nguồn: Ross, S.M. (2014). Introduction to Probability Models.
#          Academic Press. Chapter 5.
#
# Bước 2 — CONFIG_NORM: Proportional normalization
#   CONFIG_NORM = số_rule_vi_phạm / tổng_số_rule (5 rule)
#
# Bước 3 — RISK_SCORE: Weighted Sum Model (WSM)
#   RISK_SCORE = W_cve × CVE_NORM + W_config × CONFIG_NORM
#   W_cve=0.833, W_config=0.167 (AHP, Saaty 1980, mức so sánh=5)
#   Nguồn: Saaty, T.L. (1980). The Analytic Hierarchy Process.
#          McGraw-Hill.
#   Nguồn WSM: Triantaphyllou, E. (2000). Multi-Criteria Decision
#          Making Methods. Springer. Chapter 2.
#
# Bước 4 — Ngưỡng: Tứ phân vị đều [0,1]
#   [0.00, 0.25) → LOW RISK
#   [0.25, 0.50) → MEDIUM RISK
#   [0.50, 0.75) → HIGH RISK
#   [0.75, 1.00] → CRITICAL RISK
#   Nguồn: Jaynes, E.T. (1957). Information Theory and Statistical
#          Mechanics. Physical Review, 106(4), 620-630.
#          (Maximum Entropy Principle)
#
# HARD BLOCK (song song với scoring, không thay thế):
#   Có CVE CRITICAL → HARD_BLOCK=1 (exit code 1, cấm deploy)
#   Đồng thời ÉP CVE_NORM = 1.0 (bỏ qua công thức Exponential CDF ở
#   Bước 1) để RISK_SCORE/RISK_LEVEL luôn rơi vào CRITICAL RISK,
#   nhất quán với quyết định HARD BLOCK.
#   Nguồn: NIST SP 800-190 Sec 4.1.1 + Sec 5.3 item 9
#
# POLICY NGUỒN:
#   [CVE]    CVSS v3.1 — FIRST.org, Table 14
#   [CONFIG] CIS Docker Benchmark v1.6 — Rule 4.1, 4.6
#            NIST SP 800-190 — Sec 3.1.2, 3.1.4
# ============================================================

set -euo pipefail

# ── Màu sắc terminal ─────────────────────────────────────────
RED='\033[0;31m';  YELLOW='\033[0;33m'; GREEN='\033[0;32m'
BLUE='\033[0;34m'; CYAN='\033[0;36m';   BOLD='\033[1m'
RESET='\033[0m'

# ── Kiểm tra tham số đầu vào ─────────────────────────────────
TARGET_IMAGE="${1:-}"
if [ -z "$TARGET_IMAGE" ]; then
  echo -e "${RED}[!] Lỗi: Thiếu tên image.${RESET}"
  echo "    Cách dùng: $0 <image_name>"
  echo "    Ví dụ   : $0 node:14"
  echo "    Ví dụ   : $0 nginx:latest"
  exit 2
fi

# ── Kiểm tra công cụ cần thiết ───────────────────────────────
for tool in docker trivy jq bc; do
  if ! command -v "$tool" &>/dev/null; then
    echo -e "${RED}[!] Lỗi: Không tìm thấy '$tool'. Vui lòng cài đặt trước.${RESET}"
    exit 2
  fi
done

# ── Biến toàn cục ────────────────────────────────────────────
HARD_BLOCK=0
TRIVY_OUTPUT="/tmp/trivy_result_$$.json"
TIMESTAMP=$(date '+%Y-%m-%d_%H-%M-%S')
IMAGE_SLUG=$(echo "$TARGET_IMAGE" | tr '/:' '__')
OUTPUT_DIR="./reports/image"
JSON_REPORT="$OUTPUT_DIR/report_${IMAGE_SLUG}_${TIMESTAMP}.json"
mkdir -p "$OUTPUT_DIR"

declare -a FINDINGS_CVE=()
declare -a FINDINGS_CONFIG=()
declare -a FINDINGS_JSON=()

# ── Dọn dẹp file tạm khi thoát ───────────────────────────────
cleanup() { rm -f "$TRIVY_OUTPUT"; }
trap cleanup EXIT

# ── Hằng số tính điểm ────────────────────────────────────────
# λ = ln(2)/7.0 ≈ 0.10
# Anchor: CVSS_AVG=7.0 (boundary dưới HIGH band, CVSS v3.1 Table 14)
#       → CVE_NORM=0.50 (ngưỡng MEDIUM/HIGH theo tứ phân vị)
# Tính: 0.50 = 1 - e^(-λ×7.0) → λ = ln(2)/7.0 = 0.693/7.0 ≈ 0.099 ≈ 0.10
# Ý nghĩa calibration:
#   CVSS_AVG ≈ 4.0 (all MEDIUM) → CVE_NORM ≈ 0.33 → MEDIUM RISK
#   CVSS_AVG = 7.0 (all HIGH)   → CVE_NORM = 0.50 → boundary MEDIUM/HIGH
#   CVSS_AVG ≈ 9.0 (all CRITICAL, nhưng bị hard-block trước) → CVE_NORM ≈ 0.59
LAMBDA="0.10"
W_CVE="0.833"
W_CONFIG="0.167"
CONFIG_RULES_TOTAL=5   # tổng số rule config kiểm tra

# ── Hàm tính Exponential CDF bằng bc ─────────────────────────
# CVE_NORM = 1 - e^(-λ × x)
calc_cve_norm() {
  local x="$1"
  # bc không có e^x tự nhiên, dùng xấp xỉ: e^x = e(1)^x
  # Dùng công thức: e^(-λx) = exp(-λx)
  echo "scale=6; 1 - e(- $LAMBDA * $x)" | bc -l
}

# ── Hàm làm tròn đến 4 chữ số thập phân ─────────────────────
round4() {
  printf "%.4f" "$1"
}

# ── Hàm so sánh số thực ──────────────────────────────────────
# float_gte a b → true nếu a >= b
float_gte() {
  [ "$(echo "$1 >= $2" | bc -l)" -eq 1 ]
}

# ============================================================
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║      IMAGE SECURITY SCANNER              ║${RESET}"
echo -e "${BOLD}║      Docker Security Hardening Toolkit   ║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${RESET}"
echo -e "  ${CYAN}Target   :${RESET} $TARGET_IMAGE"
echo -e "  ${CYAN}Thời điểm:${RESET} $(date '+%Y-%m-%d %H:%M:%S')"
echo -e "  ${CYAN}Báo cáo  :${RESET} $JSON_REPORT"

# ── Pull image nếu chưa có local ─────────────────────────────
echo -e "\n${BLUE}[*] Kiểm tra image...${RESET}"
if ! docker image inspect "$TARGET_IMAGE" &>/dev/null; then
  echo "    Chưa có local, đang pull..."
  if ! docker pull -q "$TARGET_IMAGE" 2>/dev/null; then
    echo -e "${RED}[!] Không pull được image: $TARGET_IMAGE${RESET}"
    exit 2
  fi
fi

IMAGE_ID=$(docker image inspect "$TARGET_IMAGE" \
           --format '{{.Id}}' 2>/dev/null | cut -c8-19)
IMAGE_SIZE=$(docker image inspect "$TARGET_IMAGE" \
             --format '{{.Size}}' 2>/dev/null)
IMAGE_SIZE_MB=$(( IMAGE_SIZE / 1024 / 1024 ))
echo -e "    ✓ Image ID   : $IMAGE_ID"
echo -e "    ✓ Image Size : ${IMAGE_SIZE_MB} MB"

# ============================================================
# TẦNG 1 — TRIVY CVE SCAN
# Phân loại CVE theo CVSS v3.1 Table 14, FIRST.org
# ============================================================
echo -e "\n${BLUE}[*] Tầng 1 — Trivy CVE Scan...${RESET}"

trivy image \
  --format json \
  --output "$TRIVY_OUTPUT" \
  --quiet \
  --no-progress \
  "$TARGET_IMAGE" 2>/dev/null \
  || { echo -e "${RED}[!] Trivy scan thất bại.${RESET}"; exit 2; }

# ── Đếm CVE theo severity band (CVSS v3.1 Table 14) ─────────
CRITICAL=$(jq '[.Results[]? | .Vulnerabilities[]?
               | select(.Severity=="CRITICAL")] | length' \
               "$TRIVY_OUTPUT" 2>/dev/null || echo 0)
HIGH=$(jq     '[.Results[]? | .Vulnerabilities[]?
               | select(.Severity=="HIGH")]     | length' \
               "$TRIVY_OUTPUT" 2>/dev/null || echo 0)
MEDIUM=$(jq   '[.Results[]? | .Vulnerabilities[]?
               | select(.Severity=="MEDIUM")]   | length' \
               "$TRIVY_OUTPUT" 2>/dev/null || echo 0)
LOW=$(jq      '[.Results[]? | .Vulnerabilities[]?
               | select(.Severity=="LOW")]      | length' \
               "$TRIVY_OUTPUT" 2>/dev/null || echo 0)

CRITICAL=$(( CRITICAL + 0 ))
HIGH=$(( HIGH + 0 ))
MEDIUM=$(( MEDIUM + 0 ))
LOW=$(( LOW + 0 ))

# ── Hard Block nếu có CRITICAL CVE ───────────────────────────
# Nguồn: NIST SP 800-190 Sec 4.1.1 + Sec 5.3 item 9
if [ "$CRITICAL" -gt 0 ]; then
  HARD_BLOCK=1
fi

# ── Tính Σ CVSS score và CVSS_AVG (chỉ HIGH/MEDIUM/LOW) ─────
# Dùng CVSS score thực từ Trivy nếu có
# Fallback dùng boundary dưới của band (CVSS v3.1 Table 14):
#   HIGH: 7.0, MEDIUM: 4.0, LOW: 0.1
SUM_CVSS=$(jq '
  [.Results[]? | .Vulnerabilities[]?
  | select(.Severity == "HIGH" or .Severity == "MEDIUM" or .Severity == "LOW")
  | (
      if .CVSS.nvd.V3Score != null then .CVSS.nvd.V3Score
      elif .CVSS.redhat.V3Score != null then .CVSS.redhat.V3Score
      elif .Severity == "HIGH"   then 7.0
      elif .Severity == "MEDIUM" then 4.0
      else 0.1
      end
    )
  ] | add // 0' \
  "$TRIVY_OUTPUT" 2>/dev/null || echo "0")

SUM_CVSS=$(echo "$SUM_CVSS" | bc -l 2>/dev/null || echo "0")

# Số CVE có score (HIGH + MEDIUM + LOW)
CVE_COUNT=$(( HIGH + MEDIUM + LOW ))

# CVSS_AVG = Σ CVSS / số CVE
# Dùng CVSS_AVG thay vì Σ CVSS để tránh bão hòa khi image có nhiều CVE
# Lý do: Σ CVSS tăng tuyến tính theo số lượng CVE → CVE_NORM bão hòa ở 1.0
#        CVSS_AVG phản ánh mức nguy hiểm trung bình của từng lỗ hổng
if [ "$CVE_COUNT" -gt 0 ]; then
  CVSS_AVG=$(echo "scale=4; $SUM_CVSS / $CVE_COUNT" | bc -l)
else
  CVSS_AVG="0"
fi
CVSS_AVG=$(round4 "$CVSS_AVG")

# ── Tính CVE_NORM = 1 - e^(-λ × CVSS_AVG) ──────────────────
# Exponential CDF — Ross (2014), Chapter 5
# λ = ln(2)/7.0 ≈ 0.10
# Anchor point: CVSS_AVG = 7.0 (boundary dưới HIGH band, CVSS v3.1 Table 14)
#             → CVE_NORM = 0.50 (boundary MEDIUM/HIGH trong tứ phân vị)
# Tính: 0.50 = 1 - e^(-λ×7.0) → λ = ln(2)/7.0 = 0.693/7.0 ≈ 0.099 ≈ 0.10
# Ý nghĩa: image có CVSS_AVG = 7.0 (toàn bộ lỗ hổng là HIGH) → đúng ngưỡng HIGH RISK
CVE_NORM=$(echo "scale=6; 1 - e(- $LAMBDA * $CVSS_AVG)" | bc -l)
CVE_NORM=$(round4 "$CVE_NORM")

# ── Ép CVE_NORM = 1.0 khi tồn tại CVE CRITICAL ───────────────
# LÝ DO FIX: SUM_CVSS/CVSS_AVG ở bước trên CHỈ tính HIGH/MEDIUM/LOW
# (xem select() phía trên) — CVE CRITICAL hoàn toàn không được
# cộng vào, dù có 1 hay 50 CVE CRITICAL. Nếu không ép tay tại đây,
# CVE_NORM (và do đó RISK_SCORE) sẽ không phản ánh CVE CRITICAL,
# dẫn đến tình huống: HARD_BLOCK=1 (exit 1, "KHÔNG ĐƯỢC DEPLOY")
# nhưng RISK LEVEL hiển thị lại thấp hơn CRITICAL RISK — mâu thuẫn
# logic giữa hai phần output.
# Sau khi ép: RISK_SCORE = 0.833×1 + 0.167×CONFIG_NORM ≥ 0.833,
# luôn rơi vào band CRITICAL RISK (≥0.75) bất kể CONFIG_NORM,
# nên HARD_BLOCK và RISK_LEVEL luôn nhất quán với nhau.
if [ "$CRITICAL" -gt 0 ]; then
  CVE_NORM="1.0000"
fi

# ── Lấy top CVE để hiển thị ──────────────────────────────────
CRITICAL_LIST=$(jq -r '[.Results[]? | .Vulnerabilities[]?
  | select(.Severity=="CRITICAL")]
  | sort_by(.CVSS.nvd.V3Score // 0) | reverse | .[:5][]
  | "      • \(.VulnerabilityID)  CVSS:\(.CVSS.nvd.V3Score // "N/A")  Pkg:\(.PkgName)  Fix:\(.FixedVersion // "chưa có bản vá")"' \
  "$TRIVY_OUTPUT" 2>/dev/null || echo "")

HIGH_LIST=$(jq -r '[.Results[]? | .Vulnerabilities[]?
  | select(.Severity=="HIGH")]
  | sort_by(.CVSS.nvd.V3Score // 0) | reverse | .[:5][]
  | "      • \(.VulnerabilityID)  CVSS:\(.CVSS.nvd.V3Score // "N/A")  Pkg:\(.PkgName)  Fix:\(.FixedVersion // "chưa có bản vá")"' \
  "$TRIVY_OUTPUT" 2>/dev/null || echo "")

# ── Ghi nhận findings CVE ────────────────────────────────────
if [ "$CRITICAL" -gt 0 ]; then
  FINDINGS_CVE+=("❌ HARD BLOCK: $CRITICAL lỗ hổng CRITICAL (CVSS 9.0–10.0)")
  FINDINGS_CVE+=("   → Có thể bị khai thác từ xa, không cần xác thực, chiếm toàn bộ hệ thống")
  FINDINGS_CVE+=("   → Hành động: cập nhật base image hoặc vá CVE trước khi deploy")
  if [ -n "$CRITICAL_LIST" ]; then
    FINDINGS_CVE+=("   → Top CVE CRITICAL (ưu tiên vá trước):")
    while IFS= read -r line; do
      FINDINGS_CVE+=("$line")
    done <<< "$CRITICAL_LIST"
  fi
  FINDINGS_JSON+=("{\"category\":\"CVE\",\"rule\":\"CVE_CRITICAL\",\"severity\":\"CRITICAL\",\"count\":$CRITICAL,\"cvss_sum\":0,\"cve_norm\":1.0,\"detail\":\"$CRITICAL lỗ hổng CRITICAL — Hard Block\"}")
fi

if [ "$HIGH" -gt 0 ]; then
  FINDINGS_CVE+=("⚠️  CVE HIGH: $HIGH lỗ hổng — khai thác được, cần một số điều kiện nhất định")
  if [ -n "$HIGH_LIST" ]; then
    FINDINGS_CVE+=("   → Top CVE HIGH (ưu tiên vá sau CRITICAL):")
    while IFS= read -r line; do
      FINDINGS_CVE+=("$line")
    done <<< "$HIGH_LIST"
  fi
  FINDINGS_JSON+=("{\"category\":\"CVE\",\"rule\":\"CVE_HIGH\",\"severity\":\"HIGH\",\"count\":$HIGH,\"detail\":\"$HIGH lỗ hổng HIGH\"}")
fi

[ "$MEDIUM" -gt 0 ] && {
  FINDINGS_CVE+=("ℹ️  CVE MEDIUM: $MEDIUM lỗ hổng — cần nhiều điều kiện mới khai thác được")
  FINDINGS_JSON+=("{\"category\":\"CVE\",\"rule\":\"CVE_MEDIUM\",\"severity\":\"MEDIUM\",\"count\":$MEDIUM,\"detail\":\"$MEDIUM lỗ hổng MEDIUM\"}")
}
[ "$LOW" -gt 0 ] && {
  FINDINGS_CVE+=("ℹ️  CVE LOW: $LOW lỗ hổng — rủi ro thấp, khó khai thác trực tiếp")
  FINDINGS_JSON+=("{\"category\":\"CVE\",\"rule\":\"CVE_LOW\",\"severity\":\"LOW\",\"count\":$LOW,\"detail\":\"$LOW lỗ hổng LOW\"}")
}

echo -e "    ✓ Scan xong"
echo -e "      CRITICAL=$CRITICAL | HIGH=$HIGH | MEDIUM=$MEDIUM | LOW=$LOW"
echo -e "      Σ CVSS=$SUM_CVSS | Số CVE=$CVE_COUNT | CVSS_AVG=$CVSS_AVG → CVE_NORM=$CVE_NORM"

# ============================================================
# TẦNG 2 — DOCKER INSPECT: KIỂM TRA CẤU HÌNH IMAGE
# 5 rule, mỗi rule vi phạm tính là 1 đơn vị
# CONFIG_NORM = số_vi_phạm / 5
# ============================================================
echo -e "${BLUE}[*] Tầng 2 — Kiểm tra cấu hình image...${RESET}"

INSPECT=$(docker inspect "$TARGET_IMAGE" 2>/dev/null)
if [ -z "$INSPECT" ] || [ "$INSPECT" = "[]" ]; then
  echo -e "${RED}[!] Không lấy được metadata từ docker inspect.${RESET}"
  exit 2
fi

CONFIG_VIOLATIONS=0
ROOT_DETECTED=false
LATEST_DETECTED=false
HEALTHCHECK_MISSING=false
SECRET_DETECTED=false
SENSITIVE_PORT_DETECTED=false

# ── Rule 1: Chạy bằng root user ──────────────────────────────
# Nguồn: CIS Docker Benchmark v1.6, Rule 4.1
#        NIST SP 800-190, Section 3.1.2
USER_VAL=$(echo "$INSPECT" | jq -r '.[0].Config.User' 2>/dev/null || echo "")
if [ -z "$USER_VAL" ] || [ "$USER_VAL" = "root" ] || [ "$USER_VAL" = "0" ]; then
  ROOT_DETECTED=true
  CONFIG_VIOLATIONS=$(( CONFIG_VIOLATIONS + 1 ))
  FINDINGS_CONFIG+=("⚠️  ROOT USER [CIS 4.1]: Container chạy bằng quyền root (User='${USER_VAL:-không khai báo}')")
  FINDINGS_CONFIG+=("   → Nếu bị tấn công RCE, hacker lập tức có quyền cao nhất trong container")
  FINDINGS_CONFIG+=("   → Có thể dẫn đến Container Escape — thoát khỏi container ra host")
  FINDINGS_CONFIG+=("   → Khắc phục: thêm 'RUN useradd appuser' và 'USER appuser' vào Dockerfile")
  FINDINGS_JSON+=("{\"category\":\"CONFIG\",\"rule\":\"ROOT_USER\",\"severity\":\"HIGH\",\"violated\":true,\"detail\":\"User='${USER_VAL:-unset}' — chạy bằng root\"}")
fi

# ── Rule 2: Dùng tag :latest ─────────────────────────────────
# Nguồn: CIS Docker Benchmark v1.6, Rule 4.1 (version pinning)
#        NIST SP 800-190, Section 4.2.2
IMAGE_TAG=$(echo "$INSPECT" | jq -r '.[0].RepoTags[0] // ""' 2>/dev/null || echo "")
if echo "$IMAGE_TAG" | grep -q ":latest"; then
  LATEST_DETECTED=true
  CONFIG_VIOLATIONS=$(( CONFIG_VIOLATIONS + 1 ))
  FINDINGS_CONFIG+=("⚠️  TAG :LATEST [CIS 4.1]: Dùng tag không cố định phiên bản ($IMAGE_TAG)")
  FINDINGS_CONFIG+=("   → Tag :latest có thể thay đổi bất cứ lúc nào — nguy cơ supply chain attack")
  FINDINGS_CONFIG+=("   → Khắc phục: dùng tag cụ thể, ví dụ nginx:1.25.4")
  FINDINGS_JSON+=("{\"category\":\"CONFIG\",\"rule\":\"LATEST_TAG\",\"severity\":\"LOW\",\"violated\":true,\"detail\":\"Dùng tag :latest không cố định\"}")
fi

# ── Rule 3: Không có HEALTHCHECK ─────────────────────────────
# Nguồn: CIS Docker Benchmark v1.6, Rule 4.6
# Kỹ thuật: KHÔNG dùng -r để so sánh JSON null literal đúng
HEALTHCHECK=$(echo "$INSPECT" | jq '.[0].Config.Healthcheck' 2>/dev/null || echo "null")
if [ "$HEALTHCHECK" = "null" ]; then
  HEALTHCHECK_MISSING=true
  CONFIG_VIOLATIONS=$(( CONFIG_VIOLATIONS + 1 ))
  FINDINGS_CONFIG+=("⚠️  NO HEALTHCHECK [CIS 4.6]: Không có HEALTHCHECK instruction")
  FINDINGS_CONFIG+=("   → Orchestrator không phát hiện được container chết ngầm")
  FINDINGS_CONFIG+=("   → Khắc phục: thêm HEALTHCHECK --interval=30s CMD ... vào Dockerfile")
  FINDINGS_JSON+=("{\"category\":\"CONFIG\",\"rule\":\"NO_HEALTHCHECK\",\"severity\":\"LOW\",\"violated\":true,\"detail\":\"Không có HEALTHCHECK instruction\"}")
fi

# ── Rule 4: Secret hardcode trong ENV ────────────────────────
# Nguồn: NIST SP 800-190, Section 3.1.4 + Section 4.1.4
# Giới hạn: chỉ phát hiện secret trong ENV metadata,
#           không phát hiện secret trong file bên trong image
ENVS=$(echo "$INSPECT" | jq -r '.[0].Config.Env[]?' 2>/dev/null || echo "")
SENSITIVE_PATTERN="PASSWORD|SECRET|API_KEY|TOKEN|PRIVATE_KEY|DB_PASS|DATABASE_URL|AUTH_TOKEN"
LEAKED=$(echo "$ENVS" | grep -iE "$SENSITIVE_PATTERN" || true)
if [ -n "$LEAKED" ]; then
  SECRET_DETECTED=true
  CONFIG_VIOLATIONS=$(( CONFIG_VIOLATIONS + 1 ))
  LEAKED_KEYS=$(echo "$LEAKED" | sed 's/=.*/=***REDACTED***/' | tr '\n' ', ' | sed 's/,$//')
  FINDINGS_CONFIG+=("❌ SECRET IN ENV [NIST 3.1.4]: Secret hardcode trong biến môi trường")
  FINDINGS_CONFIG+=("   → Biến bị lộ: $LEAKED_KEYS")
  FINDINGS_CONFIG+=("   → Ai pull image này đều đọc được secret bằng 'docker inspect'")
  FINDINGS_CONFIG+=("   → Khắc phục: dùng Docker Secrets hoặc truyền qua runtime")
  FINDINGS_JSON+=("{\"category\":\"CONFIG\",\"rule\":\"SECRET_IN_ENV\",\"severity\":\"CRITICAL\",\"violated\":true,\"detail\":\"Secret trong ENV: $LEAKED_KEYS\"}")
fi

# ── Rule 5: Expose port nhạy cảm ─────────────────────────────
# Nguồn: NIST SP 800-190, Section 3.1.2 + Section 4.1.2
PORTS=$(echo "$INSPECT" | jq -r '.[0].Config.ExposedPorts | keys[]?' 2>/dev/null || echo "")
declare -A SENSITIVE_PORTS_MAP=(
  ["22/tcp"]="SSH — remote shell, NIST 800-190 Sec 4.1.2 cấm trực tiếp"
  ["23/tcp"]="Telnet — plaintext, không mã hóa"
  ["3306/tcp"]="MySQL — database không nên expose ra ngoài"
  ["5432/tcp"]="PostgreSQL — database không nên expose ra ngoài"
  ["6379/tcp"]="Redis — mặc định không có xác thực"
  ["27017/tcp"]="MongoDB — mặc định không có xác thực"
)
PORT_FOUND_FIRST=true
for port in "${!SENSITIVE_PORTS_MAP[@]}"; do
  if echo "$PORTS" | grep -q "^${port}$"; then
    if [ "$PORT_FOUND_FIRST" = true ]; then
      SENSITIVE_PORT_DETECTED=true
      CONFIG_VIOLATIONS=$(( CONFIG_VIOLATIONS + 1 ))
      PORT_FOUND_FIRST=false
    fi
    FINDINGS_CONFIG+=("⚠️  SENSITIVE PORT [NIST 3.1.2]: Expose port $port — ${SENSITIVE_PORTS_MAP[$port]}")
    FINDINGS_CONFIG+=("   → Khắc phục: xóa EXPOSE $port khỏi Dockerfile")
    FINDINGS_JSON+=("{\"category\":\"CONFIG\",\"rule\":\"SENSITIVE_PORT\",\"severity\":\"MEDIUM\",\"violated\":true,\"detail\":\"Port $port: ${SENSITIVE_PORTS_MAP[$port]}\"}")
  fi
done

# ── Tính CONFIG_NORM ─────────────────────────────────────────
# CONFIG_NORM = số_rule_vi_phạm / tổng_số_rule
# Proportional normalization — kết quả tự nhiên trong [0,1]
CONFIG_NORM=$(echo "scale=4; $CONFIG_VIOLATIONS / $CONFIG_RULES_TOTAL" | bc -l)
CONFIG_NORM=$(round4 "$CONFIG_NORM")

echo -e "    ✓ Kiểm tra xong: $CONFIG_VIOLATIONS/$CONFIG_RULES_TOTAL rule vi phạm"
echo -e "      CONFIG_NORM = $CONFIG_VIOLATIONS/$CONFIG_RULES_TOTAL = $CONFIG_NORM"

# ============================================================
# TÍNH RISK_SCORE TỔNG HỢP
# RISK_SCORE = W_cve × CVE_NORM + W_config × CONFIG_NORM
# Weighted Sum Model (Triantaphyllou 2000) + AHP (Saaty 1980)
# W_cve=0.833, W_config=0.167 (AHP mức so sánh = 5)
# ============================================================
# Luôn tính RISK_SCORE dù có HARD BLOCK hay không
# Khi HARD BLOCK: CVE_NORM=1.0 (đã gán ở trên) → RISK_SCORE phản ánh đúng mức nguy hiểm
RISK_SCORE=$(echo "scale=4; $W_CVE * $CVE_NORM + $W_CONFIG * $CONFIG_NORM" | bc -l)
RISK_SCORE=$(round4 "$RISK_SCORE")

echo -e "    ✓ RISK_SCORE = $W_CVE × $CVE_NORM + $W_CONFIG × $CONFIG_NORM = $RISK_SCORE"
# ============================================================
# IN KẾT QUẢ RA TERMINAL
# ============================================================
echo ""
echo -e "${BOLD}╔══════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║              KẾT QUẢ QUÉT               ║${RESET}"
echo -e "${BOLD}╚══════════════════════════════════════════╝${RESET}"

# ── CVE Summary ───────────────────────────────────────────────
echo -e "\n${BOLD}[ CVE RISK ]${RESET}"
echo -e "  ┌──────────┬──────────┬──────────┬──────────┐"
echo -e "  │ CRITICAL │   HIGH   │  MEDIUM  │   LOW    │"
echo -e "  ├──────────┼──────────┼──────────┼──────────┤"
printf  "  │ %-8s │ %-8s │ %-8s │ %-8s │\n" \
        "$CRITICAL" "$HIGH" "$MEDIUM" "$LOW"
echo -e "  └──────────┴──────────┴──────────┴──────────┘"
echo -e "  Σ CVSS=$SUM_CVSS | CVE=$CVE_COUNT | CVSS_AVG=$CVSS_AVG | CVE_NORM=$CVE_NORM"

if [ "${#FINDINGS_CVE[@]}" -gt 0 ]; then
  echo ""
  for f in "${FINDINGS_CVE[@]}"; do
    if [[ "$f" =~ ^❌ ]]; then
      echo -e "  ${RED}$f${RESET}"
    elif [[ "$f" =~ ^⚠️ ]]; then
      echo -e "  ${YELLOW}$f${RESET}"
    else
      echo -e "  $f"
    fi
  done
fi

# ── Config Summary ────────────────────────────────────────────
echo -e "\n${BOLD}[ CONFIG RISK ]${RESET}"
echo -e "  Rule vi phạm: $CONFIG_VIOLATIONS/$CONFIG_RULES_TOTAL  |  CONFIG_NORM = $CONFIG_NORM"

if [ "${#FINDINGS_CONFIG[@]}" -gt 0 ]; then
  echo ""
  for f in "${FINDINGS_CONFIG[@]}"; do
    if [[ "$f" =~ ^❌ ]]; then
      echo -e "  ${RED}$f${RESET}"
    elif [[ "$f" =~ ^⚠️ ]]; then
      echo -e "  ${YELLOW}$f${RESET}"
    else
      echo -e "  $f"
    fi
  done
else
  echo -e "  ${GREEN}✓ Không vi phạm rule cấu hình nào.${RESET}"
fi

# ── Risk Score tổng hợp ───────────────────────────────────────
echo -e "\n${BOLD}[ RISK SCORE TỔNG HỢP ]${RESET}"
echo -e "  Phương pháp : Weighted Sum Model (WSM)"
echo -e "  Công thức   : W_cve(${W_CVE}) × CVE_NORM(${CVE_NORM})"
echo -e "               + W_config(${W_CONFIG}) × CONFIG_NORM(${CONFIG_NORM})"
echo -e "  RISK_SCORE  : ${BOLD}$RISK_SCORE${RESET} (thang [0,1])"

# ── Xếp loại theo ngưỡng tứ phân vị đều [0,1] ───────────────
# Nguồn: Maximum Entropy Principle — Jaynes (1957)
# Áp dụng cho MỌI trường hợp, kể cả HARD BLOCK
if   float_gte "$RISK_SCORE" "0.75"; then
  RISK_LEVEL="CRITICAL RISK"
  STATUS_ICON="❌"; STATUS_COLOR=$RED
elif float_gte "$RISK_SCORE" "0.50"; then
  RISK_LEVEL="HIGH RISK"
  STATUS_ICON="🔴"; STATUS_COLOR=$RED
elif float_gte "$RISK_SCORE" "0.25"; then
  RISK_LEVEL="MEDIUM RISK"
  STATUS_ICON="🟡"; STATUS_COLOR=$YELLOW
elif float_gte "$RISK_SCORE" "0.01"; then
  RISK_LEVEL="LOW RISK"
  STATUS_ICON="🟢"; STATUS_COLOR=$GREEN
else
  RISK_LEVEL="PASS"
  STATUS_ICON="✅"; STATUS_COLOR=$GREEN
fi

# ── Quyết định cuối ───────────────────────────────────────────
echo ""
echo -e "  Ngưỡng     : [0,0.25)=LOW | [0.25,0.5)=MEDIUM | [0.5,0.75)=HIGH | [0.75,1]=CRITICAL"
echo -e "  ${STATUS_COLOR}${BOLD}  RISK LEVEL : $STATUS_ICON $RISK_LEVEL${RESET}"

if [ "$HARD_BLOCK" -eq 1 ]; then
  # In thêm banner HARD BLOCK bên dưới RISK LEVEL
  echo ""
  echo -e "${RED}${BOLD}  ╔══════════════════════════════════════════╗${RESET}"
  echo -e "${RED}${BOLD}  ║   ❌  HARD BLOCK — KHÔNG ĐƯỢC DEPLOY    ║${RESET}"
  echo -e "${RED}${BOLD}  ╚══════════════════════════════════════════╝${RESET}"
  echo -e "  ${RED}Lý do    : $CRITICAL CVE mức CRITICAL (CVSS 9.0–10.0)${RESET}"
  echo -e "  ${RED}Căn cứ   : NIST SP 800-190 Sec 4.1.1 + Sec 5.3 item 9${RESET}"
  echo -e "  ${RED}Hành động: Cập nhật base image hoặc vá CVE trước khi deploy${RESET}"
  FINAL_STATUS="HARD_BLOCK ($RISK_LEVEL)"
  EXIT_CODE=1
else
  FINAL_STATUS="$RISK_LEVEL"
  EXIT_CODE=0
fi

echo -e "${BOLD}══════════════════════════════════════════${RESET}"
echo -e "  📄 JSON report: $JSON_REPORT"
echo -e "${BOLD}══════════════════════════════════════════${RESET}"

# ============================================================
# XUẤT JSON REPORT
# ============================================================
FINDINGS_JSON_ARRAY="["
if [ "${#FINDINGS_JSON[@]}" -gt 0 ]; then
  FINDINGS_JSON_ARRAY+=$(printf '%s,' "${FINDINGS_JSON[@]}")
  FINDINGS_JSON_ARRAY="${FINDINGS_JSON_ARRAY%,}"
fi
FINDINGS_JSON_ARRAY+="]"

ALL_CVE_JSON=$(jq '[.Results[]? | .Vulnerabilities[]?
  | select(.Severity != null)
  | {
      id: .VulnerabilityID,
      severity: .Severity,
      package: .PkgName,
      installed_version: .InstalledVersion,
      fixed_version: (.FixedVersion // "no fix available"),
      cvss_score: (.CVSS.nvd.V3Score // null),
      title: (.Title // ""),
      description: (.Description // "" | .[0:200])
    }]
  | sort_by(.cvss_score // 0) | reverse' \
  "$TRIVY_OUTPUT" 2>/dev/null || echo "[]")

CREATED=$(echo "$INSPECT" | jq -r '.[0].Created // "unknown"' 2>/dev/null || echo "unknown")

jq -n \
  --arg  image          "$TARGET_IMAGE" \
  --arg  image_id       "$IMAGE_ID" \
  --arg  image_tag      "${IMAGE_TAG:-unknown}" \
  --arg  created        "$CREATED" \
  --arg  size_mb        "${IMAGE_SIZE_MB}MB" \
  --arg  timestamp      "$(date '+%Y-%m-%d %H:%M:%S')" \
  --argjson critical    "$CRITICAL" \
  --argjson high        "$HIGH" \
  --argjson medium      "$MEDIUM" \
  --argjson low         "$LOW" \
  --arg  sum_cvss       "$SUM_CVSS" \
  --argjson cve_count   "$CVE_COUNT" \
  --arg  cvss_avg       "$CVSS_AVG" \
  --arg  cve_norm       "$CVE_NORM" \
  --argjson config_violations "$CONFIG_VIOLATIONS" \
  --argjson config_total      "$CONFIG_RULES_TOTAL" \
  --arg  config_norm    "$CONFIG_NORM" \
  --arg  w_cve          "$W_CVE" \
  --arg  w_config       "$W_CONFIG" \
  --arg  risk_score     "$RISK_SCORE" \
  --arg  status         "$FINAL_STATUS" \
  --argjson hard_block  "$HARD_BLOCK" \
  --argjson root_detected         "$([ "$ROOT_DETECTED"         = true ] && echo true || echo false)" \
  --argjson latest_detected       "$([ "$LATEST_DETECTED"       = true ] && echo true || echo false)" \
  --argjson healthcheck_missing   "$([ "$HEALTHCHECK_MISSING"   = true ] && echo true || echo false)" \
  --argjson secret_detected       "$([ "$SECRET_DETECTED"       = true ] && echo true || echo false)" \
  --argjson sensitive_port        "$([ "$SENSITIVE_PORT_DETECTED" = true ] && echo true || echo false)" \
  --argjson findings    "$FINDINGS_JSON_ARRAY" \
  --argjson cve_details "$ALL_CVE_JSON" \
  '{
    "report_info": {
      "script": "script1_image_scanner",
      "version": "2.1.0",
      "toolkit": "Docker Container Security Hardening Toolkit",
      "generated_at": $timestamp,
      "scoring_method": {
        "cve_norm": "Exponential CDF: 1 - exp(-0.10 * cvss_avg)",
        "config_norm": "Proportional: violations / total_rules",
        "risk_score": "WSM: 0.833 * cve_norm + 0.167 * config_norm",
        "thresholds": "[0,0.25)=LOW | [0.25,0.5)=MEDIUM | [0.5,0.75)=HIGH | [0.75,1]=CRITICAL",
        "references": [
          "CVSS v3.1 — FIRST.org Table 14",
          "NIST SP 800-190 Sec 4.1.1, 3.1.2, 3.1.4",
          "CIS Docker Benchmark v1.6 Rule 4.1, 4.6",
          "Ross (2014) Exponential Distribution",
          "Saaty (1980) AHP",
          "Triantaphyllou (2000) WSM",
          "Jaynes (1957) Maximum Entropy"
        ]
      }
    },
    "image_info": {
      "name": $image,
      "id": $image_id,
      "tag": $image_tag,
      "created": $created,
      "size": $size_mb
    },
    "cve_risk": {
      "critical": $critical,
      "high": $high,
      "medium": $medium,
      "low": $low,
      "total": ($critical + $high + $medium + $low),
      "cve_count_scored": $cve_count,
      "sum_cvss_score": $sum_cvss,
      "cvss_avg": $cvss_avg,
      "cve_norm": $cve_norm,
      "lambda": "0.10",
      "anchor": "CVSS_AVG=7.0 (HIGH band lower bound) → CVE_NORM=0.50 (MEDIUM/HIGH boundary)",
      "hard_block": $hard_block
    },
    "config_risk": {
      "violations": $config_violations,
      "total_rules": $config_total,
      "config_norm": $config_norm,
      "checks": {
        "root_user": $root_detected,
        "latest_tag": $latest_detected,
        "no_healthcheck": $healthcheck_missing,
        "secret_in_env": $secret_detected,
        "sensitive_port": $sensitive_port
      }
    },
    "risk_assessment": {
      "w_cve": $w_cve,
      "w_config": $w_config,
      "risk_score": $risk_score,
      "status": $status,
      "formula": "risk_score = 0.833 * cve_norm + 0.167 * config_norm"
    },
    "findings": $findings,
    "cve_details": $cve_details
  }' > "$JSON_REPORT"

echo ""
echo -e "  ${GREEN}✓ Đã lưu: $JSON_REPORT${RESET}"

# ── Export cho script tổng (run_all.sh) ──────────────────────
echo "$RISK_SCORE"   > /tmp/score_image.txt
echo "$FINAL_STATUS" > /tmp/status_image.txt
echo "$CRITICAL"     > /tmp/critical_count.txt
echo "$CVE_NORM"     > /tmp/cve_norm.txt
echo "$CONFIG_NORM"  > /tmp/config_norm.txt
echo "$JSON_REPORT"  > /tmp/report_path_image.txt

exit $EXIT_CODE
