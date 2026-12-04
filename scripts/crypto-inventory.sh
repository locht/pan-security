#!/usr/bin/env bash
# pan-security: crypto-inventory.sh — liệt kê thuật toán crypto trong repo
# Sau 12/2026 (PQC emergency): flag RSA/ECDH-P256/Ed25519 kèm đề xuất migrate.
# Compatible bash 3.2 (macOS). Usage: crypto-inventory.sh <file|thư-mục>
set -u

TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <file|dir>" >&2; exit 2; }

SKIP_EXT='png|jpg|jpeg|gif|ico|woff|woff2|ttf|eot|mp[34]|pdf|zip|gz|jar|class|pyc|so|dylib|wasm|lock|dmg|7z|msi|pkg|apk|ipa'
SKIP_DIRS='node_modules|\.git/|dist/|build/|\.next/|vendor/|__pycache__|\.venv|venv/|Pods/|DerivedData|coverage|fixtures|tests/|/test/|\.pan-security|plugins/pan-security|Builds/|\.app/'
# Crypto usage nằm trong code/config — docs (.md...) nhắc tới pattern không phải usage
CODE_EXT='js|jsx|ts|tsx|mjs|cjs|py|pyi|go|rs|java|kt|kts|groovy|gradle|rb|php|cs|swift|m|mm|c|h|cc|cpp|cxx|hpp|sh|bash|zsh|json|jsonc|yaml|yml|toml|xml|ini|cfg|conf|env|properties|vue|svelte|sql|dart|lua|scala|clj|ex|exs|erl|hrl|hs|r|jl|nim|zig|proto|graphql|gql|tf|hcl|dockerfile|mk|cmake|plist'

is_bin() { echo "$1" | grep -qE "\.($SKIP_EXT)$"; }
is_skipped() {
  is_bin "$1" && return 0
  echo "$1" | grep -qE "($SKIP_DIRS)" && return 0
  echo "$1" | grep -qE '(^|/)(package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock|composer\.lock|Gemfile\.lock|poetry\.lock|Cargo\.lock|go\.sum|Package\.resolved|pubspec\.lock|flake\.lock|mix\.lock|packages\.lock\.json)$' && return 0
  return 1
}
is_code_file() {
  echo "$1" | grep -qiE "\.($CODE_EXT)$|(^|/)(Dockerfile|Makefile|CMakeLists\.txt|Package\.swift|Podfile|BUILD|WORKSPACE|\.env[^/]*|id_rsa|[^/]*\.(bash|zsh))$" && return 0
  return 1
}
# Dòng comment hoặc lệnh detection (grep/awk...) — scanner nhắc pattern ≠ dùng pattern
is_noise_line() {
  printf '%s' "$1" | grep -qE "^[[:space:]]*(#|//|\*|/\*|\"\"\"|<!--|--[[:space:]]|;[[:space:]]|%|REM[[:space:]]|rem[[:space:]])" && return 0
  printf '%s' "$1" | grep -qE '^[[:space:]]*(grep|egrep|fgrep|rg|ag|awk|sed|perl|find|case)[[:space:](]' && return 0
  # Dòng định nghĩa pattern của scanner (ENTRIES='BLOCK;;...' hoặc 'BLOCK;;...')
  printf '%s' "$1" | grep -qE '^[[:space:]]*(ENTRIES[[:space:]]*=|(BLOCK|WARN|INFO)[[:space:]]*(=|;;))' && return 0
  # Dòng định nghĩa biến-pattern (SKIP_DIRS='a|b', SECRET_GREP='...', SENSITIVE_FILES='...')
  printf '%s' "$1" | grep -qE "^[[:space:]]*[A-Z_]{3,}=['\"][^'\"]*\|" && return 0
  return 1
}

SEEN_FILE=$(mktemp -t pancrypto.XXXXXX)
trap 'rm -f "$SEEN_FILE"' EXIT

INFO_COUNT=0
report() { # sev file line regex note
  local key="$2|$4"
  grep -qxF "$key" "$SEEN_FILE" 2>/dev/null && return 0
  echo "$key" >> "$SEEN_FILE"
  # INFO là review-context — cap toàn cục tránh flood trên repo lớn
  if [ "$1" = "INFO" ]; then
    INFO_COUNT=$((INFO_COUNT+1))
    [ "$INFO_COUNT" -gt 40 ] && return 0
  fi
  # 2>/dev/null || true: tránh "write error: Broken pipe" khi output bị head cắt
  printf '%s %s:%s  [%s] %s\n' "$1" "$2" "$3" "$4" "$5" 2>/dev/null || true
}

# Format: severity;;regex;;note  (;; tránh đụng | trong regex)
ENTRIES='BLOCK;;[Mm][Dd]5([^a-zA-Z0-9]|$)|MD5;;MD5 — broken hash
BLOCK;;[Ss][Hh][Aa]-?1([^a-zA-Z0-9]|$)|SHA-1;;SHA1 — deprecated cho chữ ký
BLOCK;;3DES|\bDES\b;;DES/3DES — broken cipher
BLOCK;;AES-ECB|aes_ecb|AES_ECB|ECB mode;;ECB mode không an toàn, dùng GCM/ChaCha20-Poly1305
BLOCK;;RC4|rc4_|ARC4;;RC4 — broken stream cipher
WARN;;Math\.random\(\)|Math\.random;;PRNG không crypto-grade, không dùng cho security
WARN;;random\.(random|randint|choice|randn|sample)|np\.random|torch\.rand;;PRNG không crypto-grade
WARN;;java\.util\.Random|new Random\(|mt_rand\(|mt19937|default_rng\(\);;PRNG có thể không crypto-grade
BLOCK;;RSA[-_ ]?(512|1024)|keysize.{0,5}(512|1024)|genrsa (512|1024)|modulusLength.{0,5}(512|1024)|RS256.{0,30}1024;;RSA keysize yếu (<2048)
INFO;;ML-KEM|ML-DSA|SLH-DSA|([^a-zA-Z0-9]|^)(Kyber|Dilithium|FrodoKEM|NTRU)([^a-zA-Z0-9]|$);;PQC algorithm (NIST FIPS 203/204/205)
INFO;;argon2|scrypt|bcrypt|PBKDF2|pbkdf2;;password KDF (kiểm tra params đủ mạnh)
WARN;;alg.{0,5}(none|None)|"alg"[[:space:]]*:[[:space:]]*"none"|algorithm.{0,15}none;;JWT alg:none/confusion risk
INFO;;HKDF|HMAC|SHA-?256|SHA-?512|sha256|sha512|createHash|createHmac;;primitive OK, check usage
WARN;;P-256|secp256r1|prime256v1|curve25519|ed25519|x25519|ECDH|ECDSA|generateKeyPairSync|createECDH;;classical ECC, PQC migration candidate sau 12/2026
INFO;;([^a-zA-Z0-9]|^)RSA([^a-zA-Z0-9]|$)|rsa_|RSAES|RSASSA|openssl (dgst|pkeyutl|enc)|Cipher|Signature|KeyPair|crypto\.|createCipheriv|createDecipheriv|subtle\.|getRandomValues|WebCrypto;;crypto usage, review context'

scan_file() {
  local f="$1"
  local entry sev regex note
  while IFS= read -r entry; do
    [ -z "$entry" ] && continue
    sev="${entry%%;;*}"; rest="${entry#*;;}"
    regex="${rest%%;;*}"; note="${rest#*;;}"
    local ln line
    while IFS=: read -r ln line; do
      [ -z "$ln" ] && continue
      is_noise_line "$line" && continue
      report "$sev" "$f" "$ln" "$regex" "$note :: $(printf '%s' "$line" | cut -c1-100)"
    done < <(grep -nEi "$regex" "$f" 2>/dev/null | head -15)
  done <<EOF
$ENTRIES
EOF
}

if [ -f "$TARGET" ]; then
  is_bin "$TARGET" || scan_file "$TARGET"
elif [ -d "$TARGET" ]; then
  while IFS= read -r f; do
    is_skipped "$f" && continue
    is_code_file "$f" || continue
    scan_file "$f"
  done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f -not -path '*/.git/*' -not -path '*/node_modules/*' -print 2>/dev/null)
else
  echo "❌ Không tìm thấy: $TARGET" >&2; exit 2
fi

echo "---"
[ "$INFO_COUNT" -gt 40 ] && echo "ℹ️  INFO truncated (>40 dòng review-context — chạy verbose trên từng thư mục con để xem hết)"
echo "crypto-inventory: xong. BLOCK=thuật toán hỏng | WARN=cần review | INFO=PQC/primitive."
echo "Nhắc: sau 12/2026, classical ECC (P-256/curve25519/Ed25519/RSA) là PQC migration candidate."
