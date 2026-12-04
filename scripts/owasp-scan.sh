#!/usr/bin/env bash
# pan-security: owasp-scan.sh — deterministic scan lỗ hổng code phổ biến (OWASP)
# Bổ sung crypto-inventory (chỉ crypto) và secret-scan (chỉ secret).
# Pattern-based: bắt high-confidence misconfig = BLOCK, pattern cần context = WARN.
# Compatible bash 3.2. Usage: owasp-scan.sh <file|thư-mục>
set -u

TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <file|dir>" >&2; exit 2; }
[ -e "$TARGET" ] || { echo "❌ Không tìm thấy: $TARGET" >&2; exit 2; }

SKIP_EXT='png|jpg|jpeg|gif|ico|woff|woff2|ttf|eot|mp[34]|pdf|zip|gz|jar|class|pyc|so|dylib|wasm|lock|min\.js|map|dmg|7z|msi|pkg|apk|ipa'
SKIP_DIRS='node_modules|\.git/|dist/|build/|\.next/|vendor/|__pycache__|\.venv|venv/|Pods/|DerivedData|coverage|fixtures|tests/|/test/|\.pan-[^/]+|plugins/[^/]+/skills/|Builds/|\.app/'
CODE_EXT='js|jsx|ts|tsx|mjs|cjs|py|pyi|go|rs|java|kt|kts|groovy|rb|php|cs|swift|c|h|cc|cpp|cxx|hpp|sh|bash|json|jsonc|yaml|yml|toml|vue|svelte|sql|dart|lua|scala|ex|exs|erl|hs|r|jl|nim|zig|proto|tf|hcl'

is_skipped() {
  echo "$1" | grep -qE "\.($SKIP_EXT)$" && return 0
  echo "$1" | grep -qE "($SKIP_DIRS)" && return 0
  echo "$1" | grep -qE '(^|/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|composer\.lock|Gemfile\.lock|poetry\.lock|Cargo\.lock|go\.sum|Package\.resolved|pubspec\.lock|flake\.lock|mix\.lock|packages\.lock\.json)$' && return 0
  return 1
}
is_code_file() {
  echo "$1" | grep -qiE "\.($CODE_EXT)$" && return 0
  return 1
}
# Bỏ dòng comment / detection-command / pattern-definition — scanner nhắc ≠ dùng
is_noise_line() {
  printf '%s' "$1" | grep -qE "^[[:space:]]*(#|//|\*|/\*|\"\"\"|<!--|--[[:space:]]|;[[:space:]]|%|REM[[:space:]]|rem[[:space:]])" && return 0
  printf '%s' "$1" | grep -qE '^[[:space:]]*(grep|egrep|fgrep|rg|ag|awk|sed|perl|find|case|check|report|warn|block)[[:space:](]' && return 0
  printf '%s' "$1" | grep -qE '^[[:space:]]*(ENTRIES[[:space:]]*=|(BLOCK|WARN|INFO)[[:space:]]*(=|;;))' && return 0
  return 1
}

BLOCK=0; WARN=0; FOUND=0
b() { echo "🔴 $1"; BLOCK=1; FOUND=1; }
w() { echo "🟡 $1"; WARN=1; FOUND=1; }

scan_file() {
  local f="$1"
  local entry sev regex note
  # Format giống crypto-inventory: sev;;regex;;note
  local ENTRIES='
BLOCK;;verify[[:space:]]*=[[:space:]]*False|rejectUnauthorized[[:space:]]*:[[:space:]]*false|NODE_TLS_REJECT_UNAUTHORIZED|InsecureSkipVerify|StrictHostKeyChecking[[:space:]]+no;;TLS/SSL verification bị tắt — MITM risk
BLOCK;;Access-Control-Allow-Origin[[:space:]]*:[[:space:]]*\*|origin[[:space:]]*:[[:space:]]*["'"'"']?\*["'"'"']?|cors\(\{[^}]*credentials[[:space:]]*:[[:space:]]*true[^}]*origin[[:space:]]*:[[:space:]]*\*|Access-Control-Allow-Credentials[[:space:]]*:[[:space:]]*true;;CORS wildcard/credentials — cross-origin data theft
WARN;;innerHTML[[:space:]]*=|dangerouslySetInnerHTML|document\.write\(|\.html\(|v-html|\|[[:space:]]*safe\b|Markup\(|[^a-zA-Z]raw\(|\{!![^}]{1,100}!!\}|insertAdjacentHTML;;DOM XSS sink — kiểm tra input đã sanitize chưa
WARN;;eval\(|new Function\(|setTimeout\(["'"'"']|setInterval\(["'"'"']|vm\.runIn|execScript|Function\(.*\)\(;;eval/dynamic code — injection + bypass static analysis
WARN;;os\.system\(|os\.exec|subprocess.*shell[[:space:]]*=[[:space:]]*True|Runtime\.getRuntime\(\)\.exec|ProcessBuilder|popen\(|shell_exec\(|passthru\(|child_process\.(exec|spawn)|[^.a-zA-Z_](exec|spawn|system)\(|new[[:space:]]+ProcessImpl;;command execution với biến — command injection risk, validate input
WARN;;(SELECT|INSERT|UPDATE|DELETE|DROP|ALTER)[^"]{0,200}"[[:space:]]*\+|(SELECT|INSERT|UPDATE|DELETE)[^"]{0,200}%s|f["'"'"'](SELECT|INSERT|UPDATE|DELETE)|\$\{(req|request|params|query|body|input|user|id)[^}]*\}[^"'"'"']{0,100}(SELECT|WHERE|FROM)|sequelize\.query\(|\.raw\(|execute\([^)]*(SELECT|INSERT|UPDATE|DELETE);;SQL query build bằng string concat/template — SQL injection risk, dùng parameterized query/ORM
WARN;;pickle\.loads?\(|marshal\.loads?\(|yaml\.load\(|unserialize\(|ObjectInputStream|readObject\(|JSON\.parse\(.*reviver;;deserialization không an toàn — RCE risk với untrusted data (yaml.load cần Loader=Safe)
WARN;;path\.(join|resolve|normalize)\([^)]*(req\.|request\.|params|query|argv|input)|fs\.(readFile|createReadStream|open)\([^)]*(req\.|request\.|params)|open\([^)]*(request\.|req\.|params)|\[[^]]*(req\.|request\.|params\.|query\.|argv|input)[^]]*\][^)]*\)|\.\./[^"'"'"']*(req\.|request\.|params\.|query\.|argv|input);;path traversal — user input vào filesystem path, canonicalize + whitelist
WARN;;fetch\([^,)]{0,120}(req\.|request\.|params|query)|axios\.[a-z]+\([^,)]{0,120}(req\.|request\.|params)|requests\.(get|post)\([^,)]{0,120}(request\.|req\.|params)|http\.Get\([^)]*r\.URL|new URL\([^,)]{0,120}(req\.|request\.|params|query);;SSRF — user-controlled URL fetch, validate scheme+host allowlist
WARN;;jwt\.(verify|decode)\([^)]*\{[^}]*algorithms[^}]*none|alg[[:space:]]*=[[:space:]]*["'"'"']none|decode\([^,)]*,[[:space:]]*false|\.verify\([^)]*false\);;JWT thiếu verify alg/audience — forge risk
WARN;;["'"'"'](md5|sha1)["'"'"']|createHash\(["'"'"'](md5|sha1)|hashlib\.(md5|sha1)|MessageDigest\.getInstance\(["'"'"'](MD5|SHA-1)|CryptoJS\.(MD5|SHA1)|bcrypt\.hash.*rounds[[:space:]]*=[[:space:]]*[0-9];;weak hash/password — crypto-inventory chi tiết hơn, đây là quick flag
WARN;;localStorage\.(setItem|getItem).{0,80}(token|secret|password|jwt|session)|document\.cookie[[:space:]]*=.*(token|secret|session)|sessionStorage\.(setItem|getItem).{0,80}(token|secret|password);;credential trong client storage — XSS đánh cắp được, cân nhắc httpOnly cookie
WARN;;postMessage\([^,]+,[[:space:]]*["'"'"'][^"'"'"']*["'"'"']\)[[:space:]]*;.*//|addEventListener\(["'"'"']message["'"'"'][^)]*\)[^}]{0,200}(eval|innerHTML|location|src[[:space:]]*=);;postMessage handler thiếu origin check — cross-window injection
WARN;;[A-Za-z_.$-]*(SECRET|TOKEN|PASSWORD|PASSWD|CREDENTIAL|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?TOKEN|SESSION_?KEY|CLIENT_?SECRET)[A-Za-z_.$-]*["'"'"']?[[:space:]]*[:=][[:space:]]*["'"'"'][A-Za-z0-9+/=_.~!@#$%^&*?-]{8,}|[A-Za-z_.$-]*(SECRET|TOKEN|PASSWORD|API_?KEY|ACCESS_?KEY)[A-Za-z_.$-]*[[:space:]]*(\|\||\?\?)[[:space:]]*["'"'"'][A-Za-z0-9+/=_.~!@#$%^&*?-]{8,}|^[A-Z_]+=(SECRET|KEY|TOKEN|PASSWORD)[A-Z_]*=[A-Za-z0-9+/=_.~!@#$%^&*?-]{16,};;env/secret gán literal hoặc fallback — hardcode risk, rotate nếu đã lộ
WARN;;TODO.*(security|vuln|fixme.*inject|hack.*auth)|FIXME.*(auth|inject|xss|sqli|csrf);;TODO đánh dấu lỗ hổng chưa fix
INFO;;helmet\(|csrf\(|rateLimit|express\.rateLimit|throttle|sanitize|DOMPurify|validator\.|zod|joi|yup|class-validator|pydantic| marshmallow|wtforms;;security library detected — good, verify coverage'
  while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    case "$entry" in \#*|"") continue;; esac
    sev="${entry%%;;*}"; rest="${entry#*;;}"
    regex="${rest%%;;*}"; note="${rest#*;;}"
    local ln line
    while IFS=: read -r ln line; do
      [ -z "$ln" ] && continue
      is_noise_line "$line" && continue
      case "$sev" in
        BLOCK) b "$f:$ln  [$regex] $note :: $(printf '%s' "$line" | cut -c1-100)";;
        WARN)  w "$f:$ln  [$regex] $note :: $(printf '%s' "$line" | cut -c1-100)";;
        INFO)  [ "$VERBOSE" = "1" ] && echo "ℹ️  $f:$ln  $note";;
      esac
    done < <(grep -nEi "$regex" "$f" 2>/dev/null | head -10)
  done <<EOF
$ENTRIES
EOF
}

VERBOSE="${2:-}"
if [ -f "$TARGET" ]; then
  is_code_file "$TARGET" && scan_file "$TARGET"
elif [ -d "$TARGET" ]; then
  while IFS= read -r f; do
    is_skipped "$f" && continue
    is_code_file "$f" || continue
    scan_file "$f"
  done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f -not -path '*/.git/*' -not -path '*/node_modules/*' -print 2>/dev/null)
else
  echo "❌ Không phải file/thư mục: $TARGET" >&2; exit 2
fi

echo "---"
echo "owasp-scan: xong. BLOCK=misconfig rõ ràng | WARN=context-dependent | INFO=đã có protection."
echo "Nhắc: WARN cần LLM/người đọc context — pattern không thay thế SAST (semgrep/bandit)."
[ "$BLOCK" -gt 0 ] && exit 1
exit 0
