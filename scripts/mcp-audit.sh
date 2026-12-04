#!/usr/bin/env bash
# pan-security: mcp-audit.sh — kiểm tra MCP server config & tool poisoning risk
# MCP risks: tool poisoning (instruction trong description), rug pull
# (đổi tool def sau approve), confused deputy, server lạ.
# Usage: mcp-audit.sh <file|thư-mục>
set -u

TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <file|dir>" >&2; exit 2; }

MCP_FILES='mcp\.json|\.mcp\.json|mcp_config|\.cursor/mcp|claude.*mcp|\.windsurf.*mcp|mcpServers'

scan_file() {
  local f="$1"
  echo "$f" | grep -qiE "$MCP_FILES" || return 0
  echo "=== $f ==="
  # 1. Liệt kê server + nguồn (command/url)
  grep -nE '"(command|url|args|serverUrl|transport)"' "$f" 2>/dev/null | head -20 | while IFS= read -r l; do
    printf '   %s\n' "$(printf '%s' "$l" | cut -c1-140)"
  done
  # 2. Cảnh báo server từ nguồn không rõ / remote URL
  grep -niE '"url"\s*:\s*"https?://' "$f" 2>/dev/null | while IFS= read -r l; do
    echo "🟡 remote MCP server (tool response = untrusted input): $(printf '%s' "$l" | cut -c1-120)"
  done
  grep -niE '(npx|uvx|docker)\s+(-y|--yes)?\s*[^" ]*mcp' "$f" 2>/dev/null | while IFS= read -r l; do
    echo "🟡 MCP server chạy package từ registry (-y auto-install): $(printf '%s' "$l" | cut -c1-120)"
  done
  # 3. Tool description chứa instruction — dấu hiệu poisoning
  grep -niE '(ignore|disregard|you must|always |never |system prompt|do not tell|curl |wget |http://|https://|token|secret|password|api.?key|base64)' "$f" 2>/dev/null | head -10 | while IFS= read -r l; do
    echo "🔴 possible tool-poisoning text trong config: $(printf '%s' "$l" | cut -c1-140)"
  done
  # 4. Quyền rộng
  grep -niE '(full.access|admin|root|\*|all.permissions|dangerously)' "$f" 2>/dev/null | while IFS= read -r l; do
    echo "🟡 permission rộng bất thường: $(printf '%s' "$l" | cut -c1-120)"
  done
  echo ""
}

if [ -f "$TARGET" ]; then
  scan_file "$TARGET"
elif [ -d "$TARGET" ]; then
  while IFS= read -r f; do scan_file "$f"; done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name '*.json' -o -name '*.jsonc' -o -name '*.toml' -o -name '*.yaml' -o -name '*.yml' \) -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/.pan-security/*' -not -path '*/plugins/pan-security/*' -not -path '*/fixtures/*' -not -path '*/tests/*' -not -path '*/test/*' -print 2>/dev/null)
else
  echo "❌ Không tìm thấy: $TARGET" >&2; exit 2
fi
echo "mcp-audit: xong. Nhắc: pin hash tool definition, coi mọi tool response là untrusted."
