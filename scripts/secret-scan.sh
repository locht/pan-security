#!/usr/bin/env bash
# pan-security: secret-scan.sh — quét API key, password, private key, seed phrase
# Usage: secret-scan.sh <file|thư-mục> [--no-fail]
# Exit: 0 = sạch hoặc chỉ warn; 1 = có phát hiện mức BLOCK (trừ khi --no-fail)
set -u

TARGET="${1:-.}"
NO_FAIL=0
[ "${2:-}" = "--no-fail" ] && NO_FAIL=1
[ $# -eq 0 ] && { echo "Usage: $0 <file|dir> [--no-fail]" >&2; exit 2; }

# File nhị phân / không cần quét
SKIP_EXT='png|jpg|jpeg|gif|ico|svg|woff|woff2|ttf|eot|mp[34]|mov|avi|pdf|zip|gz|tar|jar|class|pyc|so|dylib|a|o|wasm|lock|min\.js|map|asar|pak|node|dll|exe|bin|dat|assets|resS|resource|unity3d|bundle|pdb|mdb|snap|framework|db|sqlite|sqlite3|dmg|7z|msi|pkg|apk|ipa'
# fixtures = dữ liệu giả cố ý; .pan-security/plugins/pan-security = bản copy
# do pan-security tự cài (self-match)
SKIP_DIRS='node_modules|\.git/|dist/|build/|\.next/|vendor/|__pycache__|\.venv|venv/|Pods/|DerivedData|fixtures|\.pan-[^/]+|plugins/[^/]+/skills/|Builds/|\.app/'

is_bin() { echo "$1" | grep -qE "\.($SKIP_EXT)$"; }
is_skipped() {
  is_bin "$1" && return 0
  echo "$1" | grep -qE "($SKIP_DIRS)" && return 0
  return 1
}

CRITICAL=0
WARN=0

scan_file() {
  local f="$1" line
  # Pattern BLOCK: format secret đã biết, precision ~100%
  while IFS= read -r line; do
    local ln; ln=$(printf '%s' "$line" | cut -d: -f1)
    # Giá trị có marker fake rõ ràng (alphabet, dãy số, từ placeholder) → WARN thay BLOCK
    if printf '%s' "$line" | grep -qiE 'fake|canary|dummy|placeholder|changeme|example|sample|your[-_ ]|x{4,}|0123456789|abcdefghijklmnopqrstuvwxyz|qwerty'; then
      printf '🟡 %s:%s: KNOWN-SECRET? (giá trị có vẻ fake/test — vẫn kiểm tra)  %s\n' "$f" "$ln" "$(printf '%s' "$line" | cut -c1-120)"
      WARN=$((WARN+1))
    else
      printf '🔴 %s:%s: KNOWN-SECRET  %s\n' "$f" "$ln" "$(printf '%s' "$line" | cut -c1-120)"
      CRITICAL=$((CRITICAL+1))
    fi
  done < <(grep -nE '(^|[^A-Za-z0-9])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{36}|ghu_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|ghr_[A-Za-z0-9]{36}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|glpat-[A-Za-z0-9_-]{20}|npm_[A-Za-z0-9]{36}|dop_v1_[a-f0-9]{64}|shpat_[a-f0-9]{32})' "$f" 2>/dev/null)

  # Private key: dòng CHỈ chứa marker = key thật (BLOCK); marker nhúng trong
  # văn xuôi docs = nhắc tới format (WARN)
  while IFS= read -r line; do
    local ln; ln=$(printf '%s' "$line" | cut -d: -f1)
    if printf '%s' "$line" | grep -qE '^[0-9]+:[[:space:]]*-----BEGIN [A-Z ]*PRIVATE KEY-----[[:space:]]*$'; then
      printf '🔴 %s:%s: PRIVATE-KEY  %s\n' "$f" "$ln" "$(printf '%s' "$line" | cut -c1-120)"
      CRITICAL=$((CRITICAL+1))
    else
      printf '🟡 %s:%s: KEY-MATERIAL? (nhắc tới format private key — kiểm tra có key thật không)  %s\n' "$f" "$ln" "$(printf '%s' "$line" | cut -c1-120)"
      WARN=$((WARN+1))
    fi
  done < <(grep -nE -- '-----BEGIN [A-Z ]*PRIVATE KEY-----' "$f" 2>/dev/null)

  # Pattern WARN: gán secret generic — cần entropy + ngữ cảnh
  while IFS= read -r line; do
    local ln val ent
    ln=$(printf '%s' "$line" | cut -d: -f1)
    val=$(printf '%s' "$line" | sed -E 's/^[^=:"]*[=:]"?//' | tr -d "\"' \t" | head -c 200)
    # Bỏ qua placeholder rõ ràng
    case "$val" in
      *your*|*xxx*|*example*|*placeholder*|*changeme*|*change*me*|*dummy*|*test*|*sample*|"") continue;;
    esac
    # Giá trị là TÊN biến env (ALL_CAPS) chứ không phải secret thật
    printf '%s' "$val" | grep -qE '^[A-Z][A-Z0-9_]{9,}$' && continue
    # Entropy thô: độ dài + đa dạng ký tự
    ent=$(printf '%s' "$val" | wc -c | tr -d ' ')
    if [ "$ent" -ge 16 ]; then
      printf '🟡 %s:%s: POSSIBLE-SECRET (len=%s)  %s\n' "$f" "$ln" "$ent" "$(printf '%s' "$line" | cut -c1-120)"
      WARN=$((WARN+1))
    fi
  done < <(grep -nEi '(password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|private[_-]?key|client[_-]?secret|session[_-]?key)[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9+/_.~!@#$%^&*=-]{16,}|[A-Za-z_.$-]*(SECRET|TOKEN|PASSWORD|API_?KEY|ACCESS_?KEY)[A-Za-z_.$-]*[[:space:]]*(\|\||\?\?)[[:space:]]*["'"'"'][A-Za-z0-9+/_.~!@#$%^&*=-]{12,}|^[A-Z_]+=(SECRET|KEY|TOKEN|PASSWORD)[A-Z_]*=[A-Za-z0-9+/_.~!@#$%^&*=-]{16,}' "$f" 2>/dev/null)

  # WARN→BLOCK: seed phrase / key material — chỉ flag khi có giá trị thật
  # (gán sau :=, hoặc ≥12 từ lowercase liền nhau = BIP39-style), không flag
  # docs chỉ NHẮC TỚI keyword
  while IFS= read -r line; do
    local ln; ln=$(printf '%s' "$line" | cut -d: -f1)
    printf '🔴 %s:%s: KEY-MATERIAL  %s\n' "$f" "$ln" "$(printf '%s' "$line" | cut -c1-120)"
    CRITICAL=$((CRITICAL+1))
  done < <(grep -nEi '(seed[ _-]?phrase|recovery[ _-]?phrase|mnemonic|master[ _-]?key)[[:space:]]*[:=][[:space:]]*["'"'"']?[a-z]+( [a-z]+){11,}' "$f" 2>/dev/null)
  while IFS= read -r line; do
    local ln; ln=$(printf '%s' "$line" | cut -d: -f1)
    printf '🔴 %s:%s: KEY-MATERIAL?  %s\n' "$f" "$ln" "$(printf '%s' "$line" | cut -c1-120)"
    WARN=$((WARN+1))
  done < <(grep -nE '^[[:space:]]*([a-z]{3,8}[[:space:]]+){11,}[a-z]{3,8}[[:space:]]*$' "$f" 2>/dev/null | grep -vE '^(the|and|for|with|this|that|from|have|you|are|was|were|will|would|could|should|there|their|they|them|then|than|when|where|which|while|about|into|over|after|before|between|through|during|each|other|some|such|only|also|just|like|more|most|many|much|very|here|now|out|off|once|again|still|even|back|down|well|because|until|against|under|above|below|up|on|in|at|to|of|a|an|is|it|as|be|by|do|go|he|if|me|my|no|or|so|we) ' | head -5)
}

if [ -f "$TARGET" ]; then
  # File chỉ định tường minh → luôn quét (trừ binary), bỏ qua SKIP_DIRS
  is_bin "$TARGET" || scan_file "$TARGET"
elif [ -d "$TARGET" ]; then
  while IFS= read -r f; do
    is_skipped "$f" || scan_file "$f"
  done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f -not -path '*/.git/*' -print 2>/dev/null)
else
  echo "❌ Không tìm thấy: $TARGET" >&2; exit 2
fi

echo "---"
echo "secret-scan: $CRITICAL block, $WARN warn"
[ "$CRITICAL" -gt 0 ] && [ "$NO_FAIL" -eq 0 ] && exit 1
exit 0
