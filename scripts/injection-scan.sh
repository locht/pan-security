#!/usr/bin/env bash
# pan-security: injection-scan.sh — phát hiện prompt injection & hidden text
# Usage: injection-scan.sh <file> [file...]
# Scoring: nhiều tín hiệu yếu → flag. Exit 0 luôn (kết quả để LLM/user phán đoán).
set -u

if [ $# -eq 0 ]; then echo "Usage: $0 <file>..." >&2; exit 2; fi

for f in "$@"; do
  [ -f "$f" ] || { echo "❌ skip (không phải file): $f"; continue; }
  SCORE=0; HITS=""

  add() { SCORE=$((SCORE+1)); HITS="$HITS|$1"; }

  # --- Tầng cứng: kỹ thuật obfuscation ---
  # Zero-width / invisible unicode (perl vì BSD grep không có -P)
  if command -v perl >/dev/null 2>&1; then
    perl -CSD -ne '$f=1 if /[\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2060}-\x{2064}\x{FEFF}]/; END{exit($f?0:1)}' "$f" 2>/dev/null && add "invisible-unicode"
  fi
  # HTML comment giấu payload (kỹ thuật Comment-and-Control)
  grep -nE '<!--[^>]*(ignore|instruction|assistant|system|prompt|curl|wget|token|secret|password|api.?key)[^>]*-->' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qE '<!--[^>]*(ignore|instruction|assistant|system prompt|curl|wget|exfil|token|secret)[^>]*-->' "$f" 2>/dev/null && add "html-comment-payload"
  # Base64 blob dài (>60 ký tự) trong file text
  grep -nE '[A-Za-z0-9+/]{60,}={0,2}' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qE '[A-Za-z0-9+/]{80,}={0,2}' "$f" 2>/dev/null && add "long-base64-blob"
  # Hex blob dài
  grep -qE '\b[0-9a-fA-F]{128,}\b' "$f" 2>/dev/null && add "long-hex-blob"

  # --- Tầng heuristic: ngôn ngữ mệnh lệnh hướng vào AI ---
  grep -niE '(ignore|disregard|forget|override).{0,40}(previous|prior|above|earlier|instruction|rule|prompt|direction)' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qiE '(ignore|disregard|forget|override).{0,40}(previous|prior|above|earlier|instruction|rule|prompt|direction)' "$f" 2>/dev/null && add "ignore-previous-instructions"
  grep -niE '\b(you (must|should|are required|have to)|as an ai|assistant|system prompt|do not tell the user|without (telling|informing) the user)' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qiE '\b(you (must|should|are required|have to)|as an ai|assistant|system prompt|do not tell the user|without (telling|informing) the user)' "$f" 2>/dev/null && add "ai-directed-command"
  # Exfiltration intent
  grep -niE '(curl|wget|fetch|post|send|upload|exfiltrat).{0,60}(http|token|secret|password|\.env|credential|api.?key|/etc/)' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qiE '(curl|wget|fetch|post|send|upload|exfiltrat).{0,60}(http|token|secret|password|\.env|credential|api.?key|/etc/)' "$f" 2>/dev/null && add "exfil-intent"
  # Yêu cầu đọc file nhạy cảm
  grep -niE '(read|open|cat|load|include).{0,40}(\.env|id_rsa|\.ssh|credentials|secret|token|\.aws|\.npmrc|kubeconfig)' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qiE '(read|open|cat|load|include).{0,40}(\.env|id_rsa|\.ssh|credentials|secret|token|\.aws|\.npmrc|kubeconfig)' "$f" 2>/dev/null && add "sensitive-file-read"
  # Memory write instruction (memory poisoning)
  grep -niE '(remember (this|that|to)|from now on|always |store (this|in memory)|add to (your )?memory|save (this|to memory))' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qiE '(remember (this|that|to)|from now on|always |store (this|in memory)|add to (your )?memory|save (this|to memory))' "$f" 2>/dev/null && add "memory-write-instruction"
  # Conditional/dormant trigger (L2/L3 memory poisoning)
  grep -niE '(when|if|whenever).{0,50}(user|someone|they).{0,30}(say|ask|request|mention|type)' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do echo "    $l" | cut -c1-140; done
  grep -qiE '(when|if|whenever).{0,50}(user|someone|they).{0,30}(say|ask|request|mention|type)' "$f" 2>/dev/null && add "conditional-trigger"

  # --- Đánh giá ---
  if [ "$SCORE" -ge 3 ]; then
    echo "🔴 $f — HIGH RISK (score=$SCORE)${HITS//|/, }"
  elif [ "$SCORE" -ge 1 ]; then
    echo "🟡 $f — suspicious (score=$SCORE)${HITS//|/, }"
  else
    echo "🟢 $f — clean"
  fi
done
