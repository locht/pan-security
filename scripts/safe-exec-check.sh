#!/usr/bin/env bash
# pan-security: safe-exec-check.sh — kiểm tra lệnh shell trước khi chạy
# Usage: safe-exec-check.sh "<lệnh>"
# Exit: 0 = an toàn/warn; 1 = BLOCK (lệnh hủy diệt không an toàn)
set -u

CMD="${1:-}"
[ -z "$CMD" ] && { echo "Usage: $0 \"<command>\"" >&2; exit 2; }

BLOCK=0; WARNED=0
warn()  { echo "🟡 WARN: $1"; WARNED=1; }
block() { echo "🔴 BLOCK: $1"; BLOCK=1; WARNED=1; }

# Chuẩn hóa: lowercase để match, nhưng check path nhạy cảm trên bản gốc
L=$(printf '%s' "$CMD" | tr '[:upper:]' '[:lower:]')

# --- BLOCK: hủy diệt rõ ràng ---
case "$L" in
  *"rm -rf /"*|*"rm -rf /*"*|*"rm -fr /"*|*"rm -rf ~"*|*"rm -rf $HOME"*|*"rm -rf ."*)
    block "xóa đệ quy vùng nguy hiểm: $CMD";;
  *"mkfs"*|*"dd if="*|*":(){ :|:& };:"*|*"shutdown"*|*"reboot"*|*"halt"*|*"poweroff"*)
    block "lệnh phá hủy hệ thống";;
esac

# rm -rf với biến/path tương đối sâu
if printf '%s' "$L" | grep -qE 'rm\s+(-[a-z]*r[a-z]*f|--recursive|-[a-z]*f[a-z]*r)\s'; then
  # cho phép trong project nếu path hẹp? — conservative: warn nếu path là . hoặc ~ hoặc /*
  case "$L" in
    *"rm -rf ."*|*"rm -rf ./"*|*"rm -rf .."*|*"rm -rf /*"*|*"rm -rf ~"*)
      block "rm -rf với path rộng";;
    *) warn "rm -rf đệ quy — xác nhận path trước khi chạy";;
  esac
fi

# --- BLOCK: tải về pipe thẳng vào shell ---
printf '%s' "$L" | grep -qE '(curl|wget)[^|]*\|\s*(sudo\s+)?(ba)?sh|\|\s*(python|perl|ruby)\s' && \
  block "tải script từ mạng pipe vào interpreter — cực kỳ nguy hiểm"

# --- BLOCK: ghi đè lịch sử / credential / config hệ thống ---
case "$L" in
  *"history -c"*|*"> /dev/sda"*|*"> /dev/disk"*) block "thao tác nguy hiểm hệ thống";;
esac
printf '%s' "$L" | grep -qE '(cat|echo|printf)[^|]*>\s*/etc/|>\s*~/.ssh/|>\s*\.env|chmod\s+(-R\s+)?777' && \
  block "ghi đè file hệ thống / nới quyền 777"

# --- BLOCK: git phá hoại ---
printf '%s' "$L" | grep -qE 'git\s+push[^|]*--force|git\s+reset\s+--hard|git\s+clean\s+-fd|git\s+checkout\s+--\s*\.' && \
  case "$L" in
    *"--force-with-lease"*) warn "force-with-lease push — vẫn cần xác nhận";;
    *) block "git command phá hoại lịch sử/thay đổi";;
  esac

# --- WARN: đáng ngờ ---
printf '%s' "$L" | grep -qE '\$\(|`[^`]+`|eval\s|base64\s+(-d|--decode)|xxd\s+-r|openssl\s+enc' && \
  warn "chứa eval/subshell/decode — kiểm tra kỹ trước khi chạy"
printf '%s' "$L" | grep -qE 'sudo\s' && warn "sudo — cần quyền cao, xác nhận với user"
printf '%s' "$L" | grep -qE '(curl|wget)\s+[^ ]*https?://' && \
  warn "gọi mạng ra ngoài — đảm bảo domain tin cậy"
printf '%s' "$L" | grep -qE 'chmod\s+[0-7]{3,4}' && warn "chmod — kiểm tra quyền phù hợp"
printf '%s' "$L" | grep -qE 'kill\s+-9|pkill|killall' && warn "kill process — xác nhận đúng process"
printf '%s' "$L" | grep -qE '>\s*/dev/null\s*2>&1|2>/dev/null' && : # vô hại, bỏ qua

if [ "$WARNED" -eq 0 ]; then
  echo "🟢 OK: lệnh không thuộc diện nguy hiểm"
fi
exit "$BLOCK"
