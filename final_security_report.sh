#!/bin/bash

mkdir -p reports/final

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
OUTPUT="reports/final/final_report_${TIMESTAMP}.txt"

RUNTIME_REPORT=$(ls -t reports/runtime/*.txt 2>/dev/null | head -n1)
RESOURCE_REPORT=$(ls -t reports/resource/*.txt 2>/dev/null | head -n1)

if [ -z "$RUNTIME_REPORT" ]; then
echo "[ERROR] Không tìm thấy Runtime Report"
exit 1
fi

if [ -z "$RESOURCE_REPORT" ]; then
echo "[ERROR] Không tìm thấy Resource Report"
exit 1
fi

{
echo "================================================"
echo " DOCKER SECURITY HARDENING FINAL REPORT"
echo "================================================"
echo

echo "RUNTIME SECURITY REPORT"
echo "================================================"
cat "$RUNTIME_REPORT"

echo
echo

echo "RESOURCE SECURITY REPORT"
echo "================================================"
cat "$RESOURCE_REPORT"

echo
echo
echo "================================================"
echo "REPORT INFORMATION"
echo "================================================"
echo "Runtime Source : $RUNTIME_REPORT"
echo "Resource Source: $RESOURCE_REPORT"
echo "Generated At   : $(date)"
echo "================================================"

} | tee "$OUTPUT"

echo
echo "[OK] Saved:"
echo "$OUTPUT"
