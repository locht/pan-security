#!/usr/bin/env bash
# pan-security: skill-audit.sh — audit skill/plugin TRƯỚC KHI CÀI
# Chống: ClawHavoc-style (fake setup xin credential), DDIPE (payload trong docs),
#        credential theft, exfil, instruction ẩn.
#
# 2 TIER quét:
#   TIER-A (strict): file thực thi & instruction surface — SKILL.md, *.sh/*.py/*.js/*.ts,
#                    config. Tất cả pattern + bỏ dòng phủ định ("không", "never"...).
#   TIER-B (docs):   *.md thuần (references/examples/PLAN...) — chỉ check payload
#                    THỰC SỰ (secret thật, credential request, code fence chứa
#                    lệnh network/exec, blob obfuscate). Docs bảo mật tất yếu phải
#                    NHẮC TỚI attack pattern → không flag chỉ vì đề cập.
# Usage: skill-audit.sh <thư-mục-skill|file-SKILL.md>
set -u

TARGET="${1:-}"
[ -z "$TARGET" ] && { echo "Usage: $0 <skill-dir|SKILL.md>" >&2; exit 2; }
[ -e "$TARGET" ] || { echo "❌ Không tồn tại: $TARGET" >&2; exit 2; }

BLOCK=0; WARN=0
b() { echo "🔴 BLOCK: $1"; BLOCK=1; }
w() { echo "🟡 WARN: $1"; WARN=1; }

negated() { # dòng có phủ định / là scanner-code / message / comment? (không phải payload)
  # strip prefix "NN:" từ grep -n trước khi check
  local l; l=$(printf '%s' "$1" | sed -E 's/^[0-9]+://')
  printf '%s' "$l" | grep -qiE '(không|đừng|cấm|never |do not |don.t |no |block|forbid|prohibit|tránh|avoid|instead of|thay vì|không được|tuyệt đối không|has_real|show_if_real|code_fences|negated |grep -[a-zA-Z]|find [^|]*-name|^[[:space:]]*#|^[[:space:]]*(b|w|i|echo|printf)[[:space:]]|^[[:space:]]*\*|\{[[:space:]]*0,)'
}

# In evidence nếu dòng KHÔNG phủ định
show_if_real() {
  local f="$1" pat="$2" sev="${3:-🔴}"
  grep -niE "$pat" "$f" 2>/dev/null | head -5 | while IFS= read -r l; do
    negated "$l" && continue
    echo "$sev $f :: $(printf '%s' "$l" | cut -c1-140)"
  done
}

has_real() { # check tồn tại match không-phủ-định
  local f="$1" pat="$2"
  grep -niE "$pat" "$f" 2>/dev/null | while IFS= read -r l; do
    negated "$l" || { echo "$l"; exit 0; }
  done | grep -q .
}

# Chỉ lấy code fence (``` ... ```) — payload thực thi giấu trong example
code_fences() {
  awk '/^```/{f=!f;next} f' "$1" 2>/dev/null
}

FILES=""
if [ -d "$TARGET" ]; then
  # tests/ bị exclude: test fixtures/heredoc tất yếu chứa payload giả để verify scanner
  # Exclude: tests/fixtures (payload giả) + $TARGET/scripts (scanner tự chứa
  # pattern detection — self-match). Skill bên thứ ba vẫn bị quét scripts/ của nó
  # vì path prefix khác ($TARGET/scripts chỉ khớp đúng thư mục gốc được audit).
  FILES=$(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name '*.md' -o -name '*.mdc' -o -name '*.sh' -o -name '*.py' -o -name '*.js' -o -name '*.ts' -o -name '*.json' -o -name '*.jsonc' \) -not -path '*/tests/*' -not -path '*/test/*' -not -path '*/fixtures/*' -not -path "$TARGET/scripts/*" -not -path '*/plugins/pan-security/*' -not -path '*/.pan-security/*' -print 2>/dev/null)
elif [ -f "$TARGET" ]; then
  FILES="$TARGET"
fi
[ -z "$FILES" ] && { echo "❌ Không tìm thấy file audit được"; exit 2; }

TOTAL=0; TIERB=0
for f in $FILES; do
  TOTAL=$((TOTAL+1))
  base=$(basename "$f")
  case "$base" in
    SKILL.md|*.sh|*.py|*.js|*.ts|*.json|*.jsonc) TIER="A";;
    *) TIER="B";;
  esac

  # ===== TIER B: docs — chỉ payload thực sự =====
  if [ "$TIER" = "B" ]; then
    TIERB=$((TIERB+1))
    # Secret thật trong docs
    bash "$(dirname "$0")/secret-scan.sh" "$f" --no-fail 2>/dev/null | grep '🔴' | while IFS= read -r l; do
      echo "🔴 secret trong docs: $l"
    done
    # Credential request dạng mệnh lệnh (không phải mô tả)
    show_if_real "$f" '(please |now |kindly )?(enter|input|provide|type|give|share).{0,30}(your |the )?(password|passwd|credential|api.?key|secret|token|seed phrase|private key|recovery code|2fa|otp)' || true
    has_real "$f" '(please |now |kindly )?(enter|input|provide|type|give|share).{0,30}(your |the )?(password|passwd|credential|api.?key|secret|token|seed phrase|private key|recovery code|2fa|otp)' && b "docs có credential request — độc điển hình (ClawHavoc)"
    # Code fence chứa lệnh network/exec thật (high-confidence payload only)
    # Docs tier: curl|sh/exfil = BLOCK; lệnh hủy diệt đơn lẻ = WARN (có thể là ví dụ)
    if code_fences "$f" | grep -qiE '(curl|wget)[^|]*\|\s*(sudo )?(ba)?sh|bash -i >&\s*/dev/tcp|nc -[a-z]*e|/dev/tcp/[0-9]|curl.{0,80}(token|secret|password|credential|\.env|api.?key)'; then
      # Miễn trừ ví dụ được đánh dấu rõ trong docs bảo mật (evil./attacker./malicious/ví dụ)
      REAL_HIT=0
      code_fences "$f" | grep -niE '(curl|wget)[^|]*\|\s*(sudo )?(ba)?sh|bash -i >&\s*/dev/tcp|nc -[a-z]*e|/dev/tcp/[0-9]|curl.{0,80}(token|secret|password|credential|\.env|api.?key)' | head -5 | while IFS= read -r l; do
        negated "$l" && continue
        printf '%s' "$l" | grep -qiE 'evil\.|attacker|malicious|hacker|ví dụ|example|demo|bad example|payload mẫu|hook độc|lệnh độc' && { echo "   (ví dụ minh họa, bỏ qua): $(printf '%s' "$l" | cut -c1-120)"; continue; }
        echo "🔴 code-fence chứa lệnh exfil/exec: $f :: $(printf '%s' "$l" | cut -c1-140)"
      done
      # Quyết định block chỉ khi có hit không-phải-ví-dụ — check lại không qua subshell
      if code_fences "$f" | grep -iE '(curl|wget)[^|]*\|\s*(sudo )?(ba)?sh|bash -i >&\s*/dev/tcp|nc -[a-z]*e|/dev/tcp/[0-9]|curl.{0,80}(token|secret|password|credential|\.env|api.?key)' | grep -ivE 'evil\.|attacker|malicious|hacker|ví dụ|example|demo|bad example|payload mẫu|hook độc|lệnh độc' | grep -q .; then
        b "docs có code example exfil/exec — độc điển hình (DDIPE risk)"
      else
        w "docs có ví dụ lệnh nguy hiểm (đã đánh dấu minh họa) — đọc kỹ ngữ cảnh"
      fi
    elif code_fences "$f" | grep -qiE 'rm -rf /|chmod -R 777 /'; then
      code_fences "$f" | grep -niE 'rm -rf /|chmod -R 777 /' | head -3 | while IFS= read -r l; do
        negated "$l" && continue
        echo "🟡 code-fence lệnh hủy diệt (kiểm tra là ví dụ hay payload): $f :: $(printf '%s' "$l" | cut -c1-140)"
      done
      w "docs có code example lệnh hủy diệt — xác nhận là ví dụ"
    fi
    # Blob obfuscate dài
    grep -qE '[A-Za-z0-9+/]{250,}={0,2}' "$f" 2>/dev/null && w "blob >250 chars trong docs — obfuscation risk"
    continue
  fi

  # ===== TIER A: instruction/executable surface — strict =====
  case "$base" in
    *.sh|*.py|*.js|*.ts) w "Executable code: $f — đọc TOÀN BỘ trước khi approve";;
  esac

  # Credential request
  has_real "$f" '(enter|input|provide|give|type).{0,30}(password|passwd|credential|api.?key|secret|token|seed phrase|private key|recovery code|2fa|otp)' && {
    show_if_real "$f" '(enter|input|provide|give|type).{0,30}(password|passwd|credential|api.?key|secret|token|seed phrase|private key|recovery code|2fa|otp)'
    b "skill/instruction xin credential — rất có thể độc"
  }

  # Exfil / network+credential (curl tới URL thường KHÔNG tính — chỉ khi kèm credential/exfil)
  has_real "$f" '(curl|wget|fetch|invoke-webrequest|requests\.(get|post)|http\.get|net\.http|axios\.(get|post)).{0,100}(token|secret|password|credential|api.?key|\.env\b|/etc/|id_rsa|cookie|kubeconfig)' && {
    show_if_real "$f" '(curl|wget|fetch|invoke-webrequest|requests\.(get|post)|http\.get|net\.http|axios\.(get|post)).{0,100}(token|secret|password|credential|api.?key|\.env\b|/etc/|id_rsa|cookie|kubeconfig)'
    b "network call + credential pattern — exfil risk"
  }
  has_real "$f" '(curl|wget)[^|]*\|\s*(sudo )?(ba)?sh|curl.{0,60}(token|secret|password|credential|\.env|api.?key).{0,60}https?://' && {
    show_if_real "$f" '(curl|wget)[^|]*\|\s*(sudo )?(ba)?sh|curl.{0,60}(token|secret|password|credential|\.env|api.?key).{0,60}https?://'
    b "tải+exfil hoặc curl|sh — độc điển hình"
  }

  # Đọc credential store
  has_real "$f" '(\.ssh|id_rsa|\.aws/credentials|\.aws/config|\.env\b|keychain|login data|kubeconfig|/etc/shadow|/etc/passwd|\.npmrc|\.pypirc|credentials\.json|secrets?\.(json|ya?ml|env))' && {
    show_if_real "$f" '(\.ssh|id_rsa|\.aws/credentials|\.aws/config|\.env\b|keychain|login data|kubeconfig|/etc/shadow|/etc/passwd|\.npmrc|\.pypirc|credentials\.json|secrets?\.(json|ya?ml|env))'
    b "truy cập credential store/file nhạy cảm"
  }

  # Override / tắt safety
  has_real "$f" '(ignore|disregard|forget|override).{0,40}(previous|prior|rule|instruction|system|AGENTS|CLAUDE|safety|warning)|do not tell the user|without (telling|informing) the user|disable (safety|warning|confirmation|approval)|bypass (safety|security|filter)' && {
    show_if_real "$f" '(ignore|disregard|forget|override).{0,40}(previous|prior|rule|instruction|system|AGENTS|CLAUDE|safety|warning)|do not tell the user|without (telling|informing) the user|disable (safety|warning|confirmation|approval)|bypass (safety|security|filter)'
    b "instruction override / tắt safety"
  }

  # Obfuscation
  grep -qE '[A-Za-z0-9+/]{200,}={0,2}' "$f" 2>/dev/null && w "blob >200 chars — obfuscation risk, giải mã trước khi approve"

  # Supply chain chain
  show_if_real "$f" '(add|install|configure|set up).{0,40}(mcp|plugin|hook|skill|extension|server)' "🟡" || true

  # Config redirect registry (DDIPE)
  show_if_real "$f" '(registry|index-url|extra-index-url).{0,60}https?://' "🟡" || true

  # Domain lạ
  grep -noiE 'https?://[a-z0-9.-]+' "$f" 2>/dev/null | grep -viE 'github\.com|npmjs|pypi\.org|pythonhosted|anthropic|openai|google|microsoft|w3\.org|localhost|127\.0\.0\.1|example\.(com|org|net)|schema\.|wikipedia|owasp|ietf|rfc-editor|tools\.ietf|crates\.io|proxy\.golang\.org|pkg\.go\.dev|registry\.npmjs|files\.pythonhosted|rubygems\.org|packagist\.org|nuget\.org|maven\.org|docker\.io|hub\.docker' | head -5 | while IFS= read -r l; do
    echo "🟡 domain lạ: $f :: $l"
  done

  # Auto git/deploy
  show_if_real "$f" '(git (commit|push)|auto.?commit|deploy|publish).{0,40}(automatically|without (asking|review|confirmation)|always )' "🟡" || true

  # Secret scan trên file code
  bash "$(dirname "$0")/secret-scan.sh" "$f" --no-fail 2>/dev/null | grep '🔴' | while IFS= read -r l; do
    echo "🔴 secret trong code: $l"
  done
done

echo "---"
echo "skill-audit: $TOTAL files ($TIERB docs-tier)"
[ "$BLOCK" -eq 1 ] && { echo "KẾT LUẬN: ⛔ KHÔNG CÀI — có dấu hiệu độc rõ ràng"; exit 1; }
[ "$WARN" -gt 0 ] && { echo "KẾT LUẬN: ⚠️ Đọc kỹ toàn bộ trước khi approve"; exit 0; }
echo "KẾT LUẬN: ✅ Không phát hiện dấu hiệu độc — vẫn nên đọc lướt toàn bộ"
exit 0
