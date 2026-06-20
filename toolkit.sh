#!/bin/bash

# ============================================================
# Docker Container Security Hardening Toolkit
# Menu tổng hợp:
# 1. Quét image
# 2. Kiểm tra runtime security
# 3. Kiểm tra tài nguyên container
# 4. Kiểm tra container hiện tại
# 5. Sinh Final Security Report
# 6. Thoát
# ============================================================

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SCRIPTS_DIR="$BASE_DIR/scripts"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[0;33m'
BLUE='\033[0;34m'
BOLD='\033[1m'
RESET='\033[0m'

pause_screen() {
    echo
    read -p "Nhấn Enter để quay lại menu..."
}

show_banner() {
    clear
    echo -e "${BOLD}╔══════════════════════════════════════════════╗${RESET}"
    echo -e "${BOLD}║ Docker Container Security Hardening Toolkit ║${RESET}"
    echo -e "${BOLD}╚══════════════════════════════════════════════╝${RESET}"
    echo
}

check_common_tools() {
    for tool in docker jq; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo -e "${RED}[!] Thiếu công cụ: $tool${RESET}"
            return 1
        fi
    done
    return 0
}

check_file() {
    if [ ! -f "$1" ]; then
        echo -e "${RED}[!] Không tìm thấy file: $1${RESET}"
        return 1
    fi

    if [ ! -x "$1" ]; then
        chmod +x "$1"
    fi

    return 0
}

# Tự tìm script theo nội dung, tránh lỗi sai tên file hoa/thường
find_image_script() {
    for f in "$SCRIPTS_DIR"/script1_image_scanner.sh "$SCRIPTS_DIR"/01_scan_image.sh "$SCRIPTS_DIR"/*.sh; do
        [ -f "$f" ] || continue
        if grep -qE "IMAGE SECURITY SCANNER|Trivy CVE Scan|trivy image" "$f"; then
            echo "$f"
            return 0
        fi
    done
    return 1
}

find_runtime_flags_script() {
    for f in "$SCRIPTS_DIR"/*.sh; do
        [ -f "$f" ] || continue
        if grep -qE "RT-001|HostConfig.Privileged|Docker Runtime Security Report|Running as Root" "$f"; then
            echo "$f"
            return 0
        fi
    done
    return 1
}

find_resource_script() {
    for f in "$SCRIPTS_DIR"/*.sh; do
        [ -f "$f" ] || continue
        if grep -qE "R3-01|docker stats|Resource Policy Risk Score|Resource & Benchmark" "$f"; then
            echo "$f"
            return 0
        fi
    done
    return 1
}

show_all_containers() {
    echo "Danh sách tất cả container:"
    if docker ps -a --format '{{.Names}}' | grep -q .; then
        docker ps -a --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"
    else
        echo -e "${YELLOW}[!] Hiện chưa có container nào.${RESET}"
    fi
}

check_container_exists() {
    local container="$1"

    if [ -z "$container" ]; then
        echo -e "${RED}[!] Bạn chưa nhập tên container.${RESET}"
        return 1
    fi

    if ! docker inspect "$container" >/dev/null 2>&1; then
        echo -e "${RED}[!] Container '$container' không tồn tại.${RESET}"
        echo
        echo "Bạn hãy nhập đúng tên ở cột NAMES, ví dụ:"
        echo "  resource_bad"
        echo "  resource_safe"
        echo "  dangerous-nginx"
        echo "  safe-nginx"
        return 1
    fi

    return 0
}

ensure_container_running() {
    local container="$1"
    local running

    running=$(docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null)

    if [ "$running" != "true" ]; then
        echo -e "${YELLOW}[!] Container '$container' đang không chạy.${RESET}"
        read -p "Bạn có muốn start container này không? [y/N]: " START_CHOICE

        if [[ "$START_CHOICE" =~ ^[Yy]$ ]]; then
            docker start "$container"
            echo -e "${GREEN}[✓] Đã start container: $container${RESET}"
        else
            echo -e "${YELLOW}[!] Kịch bản này cần container đang chạy.${RESET}"
            return 1
        fi
    fi

    return 0
}

============================================================
OPTION 1
IMAGE SECURITY
============================================================

scan_image() {
    show_banner
    echo -e "${BLUE}[1] Quét kiểm tra Image Security${RESET}"
    echo "Chức năng này dùng trước khi chạy container."
    echo

    if ! command -v trivy >/dev/null 2>&1; then
        echo -e "${RED}[!] Thiếu Trivy. Hãy cài Trivy trước.${RESET}"
        pause_screen
        return
    fi

    check_common_tools || {
        pause_screen
        return
    }

    SCRIPT_IMAGE="$SCRIPTS_DIR/script1_image_scanner.sh"
    if [ -z "$SCRIPT_IMAGE" ]; then
        echo -e "${RED}[!] Không tìm thấy script kịch bản 1 trong thư mục scripts.${RESET}"
        pause_screen
        return
    fi

    check_file "$SCRIPT_IMAGE" || {
        pause_screen
        return
    }

    echo "Script đang dùng: $SCRIPT_IMAGE"
    echo
    read -p "Nhập tên image cần quét, ví dụ nginx:latest hoặc node:14: " IMAGE_NAME

    if [ -z "$IMAGE_NAME" ]; then
        echo -e "${RED}[!] Bạn chưa nhập image.${RESET}"
        pause_screen
        return
    fi

    echo
    bash "$SCRIPT_IMAGE" "$IMAGE_NAME"
    EXIT_CODE=$?

    echo
    if [ "$EXIT_CODE" -eq 0 ]; then
        echo -e "${GREEN}[✓] Hoàn thành quét image.${RESET}"
    else
        echo -e "${YELLOW}[!] Script trả về exit code $EXIT_CODE.${RESET}"
        echo -e "${YELLOW}    Có thể image bị HARD BLOCK hoặc có lỗi trong quá trình quét.${RESET}"
    fi

    pause_screen
}

============================================================
OPTION 2
RUNTIME SECURITY
============================================================

check_runtime_flags() {
    show_banner
    echo -e "${BLUE}[2] Kiểm tra flags runtime${RESET}"
    echo "Chức năng này dùng để kiểm tra cấu hình bảo mật runtime của container."
    echo

    check_common_tools || {
        pause_screen
        return
    }

    SCRIPT_RUNTIME="$SCRIPTS_DIR/script2_check_runtime.sh"
    if [ -z "$SCRIPT_RUNTIME" ]; then
        echo -e "${RED}[!] Không tìm thấy script kịch bản 2 trong thư mục scripts.${RESET}"
        pause_screen
        return
    fi

    check_file "$SCRIPT_RUNTIME" || {
        pause_screen
        return
    }

    echo "Script đang dùng: $SCRIPT_RUNTIME"
    echo

    show_all_containers
    echo
    echo "Gợi ý container cho kịch bản 2: dangerous-nginx hoặc safe-nginx"
    echo

    read -p "Nhập tên container cần kiểm tra flags: " CONTAINER_NAME

    check_container_exists "$CONTAINER_NAME" || {
        pause_screen
        return
    }

    echo
    bash "$SCRIPT_RUNTIME" "$CONTAINER_NAME"
    EXIT_CODE=$?

    echo
    if [ "$EXIT_CODE" -eq 0 ]; then
        echo -e "${GREEN}[✓] Hoàn thành kiểm tra runtime flags.${RESET}"
    else
        echo -e "${YELLOW}[!] Script trả về exit code $EXIT_CODE.${RESET}"
    fi

    pause_screen
}

============================================================
OPTION 3
RESOURCE SECURITY
============================================================

check_resources() {
    show_banner
    echo -e "${BLUE}[3] Kiểm tra tài nguyên runtime${RESET}"
    echo "Chức năng này dùng để kiểm tra CPU, RAM, PID và docker stats."
    echo

    check_common_tools || {
        pause_screen
        return
    }

    SCRIPT_RESOURCE="$SCRIPTS_DIR/script3_resources.sh"
    if [ -z "$SCRIPT_RESOURCE" ]; then
        echo -e "${RED}[!] Không tìm thấy script kịch bản 3 trong thư mục scripts.${RESET}"
        pause_screen
        return
    fi

    check_file "$SCRIPT_RESOURCE" || {
        pause_screen
        return
    }

    echo "Script đang dùng: $SCRIPT_RESOURCE"
    echo

    show_all_containers
    echo
    echo "Gợi ý container cho kịch bản 3: resource_bad hoặc resource_safe"
    echo

    read -p "Nhập tên container cần kiểm tra tài nguyên: " CONTAINER_NAME

    check_container_exists "$CONTAINER_NAME" || {
        pause_screen
        return
    }

    ensure_container_running "$CONTAINER_NAME" || {
        pause_screen
        return
    }

    EXIT_CODE=$?

    echo
    if [ "$EXIT_CODE" -eq 0 ]; then
        echo -e "${GREEN}[✓] Hoàn thành kiểm tra tài nguyên runtime.${RESET}"
    else
        echo -e "${YELLOW}[!] Script trả về exit code $EXIT_CODE.${RESET}"
    fi

    pause_screen
}

============================================================
OPTION 4
SHOW CONTAINERS
============================================================

show_current_containers_menu() {
    show_banner
    echo -e "${BLUE}[4] Kiểm tra container hiện tại${RESET}"
    echo

    check_common_tools || {
        pause_screen
        return
    }

    show_all_containers

    echo
    echo "Ghi chú:"
    echo "- Container có trạng thái 'Up' là đang chạy."
    echo "- Container có trạng thái 'Exited' là đã dừng."
    echo "- Kịch bản 2 nên dùng container đang có trong danh sách."
    echo "- Kịch bản 3 cần container đang chạy để docker stats lấy được dữ liệu."

    pause_screen
}

============================================================
OPTION 5
FINAL REPORT
============================================================

generate_final_report() {

show_banner

echo -e "${BLUE}[6] Final Security Report${RESET}"
echo

SCRIPT_FINAL="$SCRIPTS_DIR/final_security_report.sh"

check_file "$SCRIPT_FINAL" || {
    pause_screen
    return
}

bash "$SCRIPT_FINAL"

echo
pause_screen

}

============================================================
MAIN MENU
============================================================
while true; do
    show_banner
    echo "1. Quét Image Security" 
    echo "2. Kiểm tra Runtime Security" 
    echo "3. Kiểm tra Resource Security" 
    echo "4. Xem Container hiện tại" 
    echo "5. Sinh Final Security Report" 
    echo "6. Thoát"
    echo
    read -p "Nhập lựa chọn [1-6]: " CHOICE

    case "$CHOICE" in
        1)
            scan_image
            ;;
        2)
            check_runtime_flags
            ;;
        3)
            check_resources
            ;;
        4)
            show_current_containers_menu
            ;;
        5) 
            generate_final_report 
            ;; 
        6) 
            echo 
            echo "Thoát Docker Security Hardening Toolkit." 
            exit 0 
            ;;        
        *)
            echo -e "${RED}[!] Lựa chọn không hợp lệ.${RESET}"
            sleep 1
            ;;
    esac
done
