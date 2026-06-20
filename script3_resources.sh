#!/bin/bash
# SCRIPT 3: TÍNH RỦI RO CỦA VIỆC GIỚI HẠN TÀI NGUYÊN TRONG CONTAINER
REPORT_DIR="./reports/resource"

TIMESTAMP=$(date +"%Y%m%d_%H%M%S")

REPORT_FILE="$REPORT_DIR/resource_report_${1}_${TIMESTAMP}.txt"

RESULT_JSON="$REPORT_DIR/resource_result_${1}_${TIMESTAMP}.json"

mkdir -p "$REPORT_DIR"

# ==========================================
# CÁC HẰNG SỐ CẤU HÌNH VÀ TRỌNG SỐ ĐÁNH GIÁ
# Nguồn: Kubernetes VPA, CIS Benchmark, CVSS v3.1
# ==========================================

# 1. Biên độ an toàn (Safety Margin Buffer) - Dùng tính L_opt
BUFFER_MEM=0.15   # 15% cho RAM 
BUFFER_CPU=0.15   # 15% cho CPU 

# 2. Ngưỡng lý tưởng tĩnh (Static Optimal Limit)
LOPT_PID=100      # Chống Fork Bomb theo chuẩn CIS

# 3. Trọng số rủi ro CVSS (Weights) - Dùng tính Total Score
WEIGHT_MEM=0.56   # Tính sẵn sàng bị ảnh hưởng High
WEIGHT_PID=0.56   # Tính sẵn sàng bị ảnh hưởng High
WEIGHT_CPU=0.22   # Tính sẵn sàng bị ảnh hưởng Low

get_runtime_metrics() {
    local container_id=$1
    echo "[*] Đang đo đạc Baseline cho container: $container_id..."
    
    # Lấy dữ liệu thô từ docker stats
    local cpu_raw=$(docker stats --no-stream --format "{{.CPUPerc}}" $container_id | tr -d '%')
    local mem_raw=$(docker stats --no-stream --format "{{.MemUsage}}" $container_id | awk '{print $1}')
    local pid_raw=$(docker stats --no-stream --format "{{.PIDs}}" $container_id)

    # -----------------------------------------
    # CHUẨN HÓA DỮ LIỆU THÀNH SỐ TOÁN HỌC (BASELINE)
    # -----------------------------------------
    
    # CPU: Giữ nguyên số thập phân (Ví dụ: 49.64)
    BASELINE_CPU=$cpu_raw
    
    # RAM: Gọi hàm quy đổi về MB
    BASELINE_MEM=$(convert_to_mb "$mem_raw")
    
    # PID: Giữ nguyên số nguyên
    BASELINE_PID=$pid_raw

    echo "  - CPU Baseline: ${BASELINE_CPU}%"
    echo "  - RAM Baseline: ${BASELINE_MEM} MB"
    echo "  - PID Baseline: ${BASELINE_PID} tiến trình"
}

# Hàm chuẩn hóa dung lượng RAM về đơn vị Megabyte (MB)
convert_to_mb() {
    local raw_val=$1
    
    # Tách riêng phần số và phần chữ
    local num=$(echo "$raw_val" | sed 's/[A-Za-z]*//g')
    local unit=$(echo "$raw_val" | sed 's/[0-9.]*//g')

    # Dùng awk để tính toán số thập phân (Bash không tính được số thập phân)
    awk -v n="$num" -v u="$unit" 'BEGIN {
        if (u ~ /GiB|GB/) { printf "%.2f\n", n * 1024 }
        else if (u ~ /MiB|MB/) { printf "%.2f\n", n }
        else if (u ~ /KiB|KB/) { printf "%.2f\n", n / 1024 }
        else if (u ~ /B/) { printf "%.2f\n", n / 1048576 }
        else { printf "%.2f\n", n }
    }'
}

# ==========================================
# HÀM TÍNH TOÁN NGƯỠNG LÝ TƯỞNG (L_opt)
# ==========================================
calculate_optimal_limits() {
    echo "[*] Đang tính toán Ngưỡng giới hạn lý tưởng (L_opt)..."

    # 1. Tính L_opt cho CPU (Dùng awk để nhân số thập phân)
    # Công thức: L_opt_cpu = Baseline_cpu * (1 + 0.10)
    LOPT_CPU=$(awk -v base="$BASELINE_CPU" -v buf="$BUFFER_CPU" 'BEGIN { printf "%.2f", base * (1 + buf) }')

    # 2. Tính L_opt cho RAM (Có tích hợp ràng buộc vật lý 6MB của Docker)
    LOPT_MEM=$(awk -v base="$BASELINE_MEM" -v buf="$BUFFER_MEM" 'BEGIN { 
        opt = base * (1 + buf)
        # Nếu ngưỡng lý tưởng theo toán học nhỏ hơn 6MB (Hard limit của Docker) thì ép nó lên 6MB vì ko thể cấu hình thấp hơn được nữa
        if (opt < 6.00) {
            opt = 6.00
        }
        printf "%.2f", opt 
    }')

    # 3. L_opt cho PID (Áp dụng ngưỡng chặn tĩnh từ chuẩn CIS)
    LOPT_PID_FINAL=$LOPT_PID

    # In kết quả ra màn hình để kiểm tra (Debug)
    echo "  -> [Tối ưu] L_opt CPU: ${LOPT_CPU}%"
    echo "  -> [Tối ưu] L_opt RAM: ${LOPT_MEM} MB"
    echo "  -> [Tối ưu] L_opt PID: ${LOPT_PID_FINAL} tiến trình"
}

# ==========================================
# HÀM KIỂM TRA CẤU HÌNH THỰC TẾ (L_real)
# ==========================================
get_real_limits() {
    local container_id=$1
    echo "[*] Đang kiểm tra cấu hình Limit thực tế (L_real)..."

    # 1. Lấy RAM Limit thực tế (Đơn vị byte -> Đổi ra MB)
    local mem_bytes=$(docker inspect --format '{{.HostConfig.Memory}}' $container_id)
    if [ "$mem_bytes" -eq 0 ]; then
        LREAL_MEM=0 # Bằng 0 nghĩa là KHÔNG set limit (Nguy hiểm)
    else
        LREAL_MEM=$(awk -v bytes="$mem_bytes" 'BEGIN { printf "%.2f", bytes / 1048576 }')
    fi

    # 2. Lấy CPU Limit thực tế (Docker lưu NanoCPUs, chia 10^7 để ra phần trăm)
    local nano_cpus=$(docker inspect --format '{{.HostConfig.NanoCpus}}' $container_id)
    if [ "$nano_cpus" -eq 0 ]; then
        LREAL_CPU=0 # Không set limit
    else
        LREAL_CPU=$(awk -v nano="$nano_cpus" 'BEGIN { printf "%.2f", nano / 10000000 }')
    fi

    # 3. Lấy PID Limit thực tế
    local pids_limit=$(docker inspect --format '{{.HostConfig.PidsLimit}}' $container_id)
    # Trong Docker, nếu không set PidsLimit, nó có thể trả về 0 hoặc <nil>
    if [ "$pids_limit" == "0" ] || [ "$pids_limit" == "<nil>" ] || [ -z "$pids_limit" ]; then
        LREAL_PID=0
    else
        LREAL_PID=$pids_limit
    fi

    echo "  -> [Thực tế] Limit CPU: ${LREAL_CPU}% (0 = Không giới hạn)"
    echo "  -> [Thực tế] Limit RAM: ${LREAL_MEM} MB (0 = Không giới hạn)"
    echo "  -> [Thực tế] Limit PID: ${LREAL_PID} (0 = Không giới hạn)"
}

# ==========================================
# HÀM PHỤ TRỢ: TÍNH ĐIỂM S_i BẰNG AWK
# ==========================================
calculate_Si() {
    local l_real=$1
    local l_opt=$2
    local weight=$3

    # Dùng awk để tính toán số thập phân, trị tuyệt đối và hàm max()
    awk -v r="$l_real" -v o="$l_opt" -v w="$weight" 'BEGIN {
        # Kịch bản ngoại lệ: Nếu thực tế = 0 (Không set limit), điểm = 0 ngay lập tức
        if (r == 0 || r == "") {
            printf "0.00"
        } else {
            # 1. Tính độ lệch (L_real - L_opt) / L_opt
            err = (r - o) / o
            
            # 2. Lấy trị tuyệt đối (Absolute value)
            if (err < 0) { err = -err }
            
            # 3. Tính sai số MAPE (%)
            mape = err * 100
            
            # 4. Tính điểm phạt (Penalty)
            penalty = w * mape
            
            # 5. Tính điểm an toàn S_i (100 - Penalty)
            score = 100 - penalty
            
            # 6. Hàm max(0, score): Không cho điểm âm
            if (score < 0) { score = 0 }
            
            # Trả về kết quả làm tròn 2 chữ số thập phân
            printf "%.2f", score
        }
    }'
}

# ==========================================
# HÀM TỔNG HỢP: TÍNH TỔNG ĐIỂM & QUY ĐỔI CVSS
# ==========================================
calculate_security_score() {
    echo "[*] Đang đánh giá rủi ro và tính điểm CVSS..."

    # 1. Tính điểm Si cho từng policy
    S_MEM=$(calculate_Si "$LREAL_MEM" "$LOPT_MEM" "$WEIGHT_MEM")
    S_CPU=$(calculate_Si "$LREAL_CPU" "$LOPT_CPU" "$WEIGHT_CPU")
    S_PID=$(calculate_Si "$LREAL_PID" "$LOPT_PID_FINAL" "$WEIGHT_PID")

    echo "  -> Điểm an toàn RAM (S_mem): $S_MEM / 100"
    echo "  -> Điểm an toàn CPU (S_cpu): $S_CPU / 100"
    echo "  -> Điểm an toàn PID (S_pid): $S_PID / 100"

    # 2. Tính Tổng điểm an toàn (Trung bình cộng 3 policy)
    TOTAL_SCORE=$(awk -v smem="$S_MEM" -v scpu="$S_CPU" -v spid="$S_PID" 'BEGIN {
        printf "%.2f", (smem + scpu + spid) / 3
    }')

    # 3. Quy đổi sang Rủi ro và hệ điểm CVSS (Thang 10)
    # Risk = 100 - Total_Score, CVSS = Risk / 10
    CVSS_SCORE=$(awk -v total="$TOTAL_SCORE" 'BEGIN {
        risk = 100 - total
        cvss = risk / 10
        printf "%.1f", cvss # CVSS thường chỉ lấy 1 số sau dấu phẩy
    }')

    # 4. Gắn nhãn phân loại (Severity Label) theo chuẩn FIRST CVSS v3.1
    SEVERITY=$(awk -v cvss="$CVSS_SCORE" 'BEGIN {
        if (cvss >= 9.0) print "CRITICAL"
        else if (cvss >= 7.0) print "HIGH"
        else if (cvss >= 4.0) print "MEDIUM"
        else if (cvss > 0.0) print "LOW"
        else print "NONE"
    }')

    # ==========================================
    # IN KẾT QUẢ BÁO CÁO ĐẦU RA (OUTPUT REPORT)
    # ==========================================
    echo "--------------------------------------------------"
    echo " BÁO CÁO KIỂM TOÁN TÀI NGUYÊN CONTAINER"
    echo "--------------------------------------------------"
    echo " Tổng điểm An toàn hệ thống : $TOTAL_SCORE / 100"
    echo " Điểm rủi ro Base CVSS v3.1 : $CVSS_SCORE / 10.0"
    echo " Mức độ Nghiêm trọng        : [$SEVERITY]"
    echo "--------------------------------------------------"
}

# ==========================================
# KHỞI CHẠY SCRIPT 
# ==========================================
main() {
    # Kiểm tra xem người dùng có nhập Container ID không
    if [ -z "$1" ]; then
        echo "Sử dụng: $0 <container_id_hoặc_name>"
        exit 1
    fi

    local target_container=$1
    echo "Đang rà quét Container: $target_container..."
    echo "--------------------------------------------------"

    # Gọi tuần tự 4 bước thuật toán
    get_runtime_metrics "$target_container"
    calculate_optimal_limits
    get_real_limits "$target_container"
    calculate_security_score
}

# Bắt đầu chạy script
main "$1"