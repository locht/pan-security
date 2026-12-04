#!/usr/bin/env bash
# pan-security: repo-scan.sh — quét toàn repo, tổng hợp tất cả scanner
# Usage: repo-scan.sh <thư-mục>
set -u

TARGET="${1:-.}"
DIR="$(cd "$(dirname "$0")" && pwd)"
[ $# -eq 0 ] && { echo "Usage: $0 <dir>" >&2; exit 2; }
[ -d "$TARGET" ] || { echo "❌ Không phải thư mục: $TARGET" >&2; exit 2; }

echo "=========================================="
echo " PAN-SECURITY repo-scan: $TARGET"
echo "=========================================="

echo; echo "### 1. SECRET-SCAN ###"
bash "$DIR/secret-scan.sh" "$TARGET" --no-fail || true

echo; echo "### 2. INJECTION-SCAN (memory/rule files) ###"
bash "$DIR/memory-audit.sh" "$TARGET" || true

echo; echo "### 3. CRYPTO-INVENTORY ###"
bash "$DIR/crypto-inventory.sh" "$TARGET" | grep -vE 'INFO.*(sha256|sha512|hkdf|hmac|argon|scrypt|bcrypt|pbkdf2)' | head -60 || true

echo; echo "### 4. MCP-AUDIT ###"
bash "$DIR/mcp-audit.sh" "$TARGET" || true

echo; echo "### 4b. SUPPLY-CONFIG-CHECK ###"
bash "$DIR/supply-config-check.sh" "$TARGET" || true

echo; echo "### 4c. SKILL/HOOK AUDIT (nếu có plugin/hook config) ###"
bash "$DIR/hook-audit.sh" "$TARGET" || true

echo; echo "### 4d. OWASP CODE SCAN ###"
bash "$DIR/owasp-scan.sh" "$TARGET" || true

echo; echo "### 4e. CI/CD AUDIT ###"
bash "$DIR/ci-audit.sh" "$TARGET" || true

echo; echo "### 4f. GIT HISTORY SECRET SCAN ###"
if [ -d "$TARGET/.git" ]; then
  bash "$DIR/git-secret-scan.sh" "$TARGET" || true
else
  echo "ℹ️  Không phải git repo — bỏ qua history scan"
fi

echo; echo "### 4g. SAST BRIDGE (semgrep/bandit/gitleaks nếu có cài) ###"
bash "$DIR/sast-bridge.sh" "$TARGET" || true

echo; echo "### 5. DEPENDENCY AUDIT (nếu có lockfile) ###"
echo "--- 5a. OSV.dev (CVE feed tự động — luôn mới nhất) ---"
bash "$DIR/osv-check.sh" "$TARGET" --no-fail || true
echo "--- 5b. Manifest phát hiện (kể cả nested) ---"
find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name 'package-lock.json' -o -name 'yarn.lock' -o -name 'pnpm-lock.yaml' -o -name 'requirements*.txt' -o -name 'poetry.lock' -o -name 'Pipfile.lock' -o -name 'Cargo.lock' -o -name 'go.mod' -o -name 'go.sum' -o -name 'pubspec.yaml' -o -name 'pubspec.lock' -o -name 'Podfile.lock' -o -name 'composer.lock' -o -name 'Gemfile.lock' -o -name 'packages.lock.json' \) -print 2>/dev/null | head -20 | while IFS= read -r f; do
  echo "📦 ${f#$TARGET/}"
done
LOCKS=$(find "$TARGET" -maxdepth 4 -name 'package-lock.json' 2>/dev/null | head -3)
if [ -n "$LOCKS" ]; then
  echo "→ gợi ý: chạy 'npm audit' trong từng thư mục có package-lock.json"
elif find "$TARGET" -maxdepth 4 -name 'requirements*.txt' 2>/dev/null | grep -q .; then
  echo "→ gợi ý: pip-audit -r requirements.txt"
elif find "$TARGET" -maxdepth 4 -name 'Cargo.lock' 2>/dev/null | grep -q .; then
  echo "→ gợi ý: cargo audit"
fi

echo; echo "### 6. FILE NHẠY CẢM BỊ COMMIT ###"
# Chỉ file ĐANG TRACKED trong git mới là "bị commit" — file untracked/.gitignore
# chỉ là tồn tại trên disk, không phải rò rỉ
if [ -d "$TARGET/.git" ]; then
  (cd "$TARGET" && git ls-files) | grep -iE '(^|/)(\.env(\.|$)|[^/]*\.(pem|key|p12|pfx)$|id_rsa|id_dsa|id_ecdsa|id_ed25519|[^/]*credentials[^/]*|kubeconfig|\.netrc|\.npmrc|\.pypirc)$' \
    | grep -vE 'example\.|\.example|sample\.|template\.|\.md$|dist/|build/' | head -20 | while IFS= read -r f; do
    echo "🔴 tracked: $f"
  done
else
  echo "ℹ️  Không phải git repo — liệt kê file nhạy cảm trên disk (chưa chắc đã commit):"
  find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name 'id_rsa*' -o -name '*credentials*' -o -name '*.p12' -o -name '*.pfx' -o -name 'kubeconfig' -o -name '.npmrc' -o -name '.pypirc' \) -not -path '*/node_modules/*' -not -path '*/.git/*' -print 2>/dev/null | head -20 | while IFS= read -r f; do
    case "$f" in *example*|*sample*|*template*|*.example|example.*) continue;; esac
    echo "🟡 trên disk: ${f#$TARGET/}"
  done
fi
[ -f "$TARGET/.gitignore" ] && grep -qE '^\.env' "$TARGET/.gitignore" || echo "🟡 .gitignore thiếu rule cho .env / file nhạy cảm"

echo; echo "=========================================="
echo " repo-scan: xong. Xem từng section để xử lý."
echo "=========================================="
