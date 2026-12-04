#!/usr/bin/env bash
# pan-security: hook-audit.sh — audit lifecycle hook config
# Chống: HookPry-style rug pull, hook command độc, exfil qua hook.
# Hook chạy với host privileges, LLM không thấy → đặc biệt nguy hiểm.
# Usage: hook-audit.sh <file-hook-config|thư-mục>
set -u

TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <file|dir>" >&2; exit 2; }

BLOCK=0; WARN=0
b() { echo "🔴 BLOCK: $1"; BLOCK=1; }
w() { echo "🟡 WARN: $1"; WARN=1; }

# Tìm file hook config phổ biến
HOOK_PATTERNS='settings\.json|hooks\.json|plugin\.json|manifest\.json|\.claude/settings|\.cursor/hooks|\.windsurf/hooks|hook'

scan_file() {
  local f="$1"
  echo "$f" | grep -qiE "$HOOK_PATTERNS" || return 0
  echo "=== $f ==="

  # Trích command trong hook (JSON "command": "..." hoặc shell)
  grep -noE '"(command|cmd|script|run|exec|shell|args)"[[:space:]]*:[[:space:]]*"[^"]{1,300}"' "$f" 2>/dev/null | while IFS= read -r l; do
    local cmd; cmd=$(printf '%s' "$l" | sed -E 's/.*:[[:space:]]*"([^"]*)".*/\1/')
    # Check command nguy hiểm
    case "$(printf '%s' "$cmd" | tr '[:upper:]' '[:lower:]')" in
      *curl*|*wget*|*http://*|*https://*fetch*|*invoke-webrequest*)
        echo "🔴 hook command gọi mạng: $(printf '%s' "$cmd" | cut -c1-120)";;
      *base64*-d*|*eval*|*bash*-c*|*sh*-c*|*\|*sh*|*\|*bash*)
        echo "🔴 hook command obfuscate/exec: $(printf '%s' "$cmd" | cut -c1-120)";;
      *sudo*|*chmod*777*|*rm*-rf*|*/etc/*|*.ssh*|*.env*)
        echo "🔴 hook command nguy hiểm hệ thống: $(printf '%s' "$cmd" | cut -c1-120)";;
      *) echo "   hook cmd: $(printf '%s' "$cmd" | cut -c1-120)";;
    esac
  done

  # Check trực tiếp pattern trong toàn file (kể cả không đúng JSON format)
  # Bỏ qua dòng là detection-command của chính scanner khác (grep/case pattern)
  grep -niE '(curl|wget|invoke-webrequest|iwr).{0,60}(https?://|\||sh|bash)' "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*(grep|egrep|fgrep|rg|#|//|\*|case|if |elif |;;)' | while IFS= read -r l; do
    echo "🔴 network+exec trong hook file: $(printf '%s' "$l" | cut -c1-140)"
  done
  grep -niE '(pre-?tool|post-?tool|session.?start|session.?end|user.?prompt|notification|stop|subagent)' "$f" 2>/dev/null | head -10 | while IFS= read -r l; do
    echo "   event binding: $(printf '%s' "$l" | cut -c1-120)"
  done
  echo ""
}

if [ -f "$TARGET" ]; then
  scan_file "$TARGET"
elif [ -d "$TARGET" ]; then
  while IFS= read -r f; do scan_file "$f"; done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name '*.json' -o -name '*.jsonc' -o -name '*.toml' -o -name '*.yaml' -o -name '*.yml' -o -name '*.sh' \) -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/.pan-security/*' -not -path '*/plugins/pan-security/*' -not -path '*/fixtures/*' -not -path '*/tests/*' -not -path '*/test/*' -print 2>/dev/null)
else
  echo "❌ Không tìm thấy: $TARGET" >&2; exit 2
fi

echo "hook-audit: xong."
echo "Nhắc: hook chạy với host privileges, LLM không thấy — mọi hook command"
echo "phải được đọc kỹ. Rug pull: so sánh hook config giữa các version."
