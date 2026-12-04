#!/usr/bin/env bash
# pan-security: git-secret-scan.sh — quét secret trong git HISTORY
# secret-scan chỉ quét working tree; secret đã commit/push vẫn nằm trong history.
# Usage: git-secret-scan.sh <thư-mục-git>
set -u

TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <git-dir>" >&2; exit 2; }

# Pattern secret đã biết (format ~100% precision)
SECRET_GREP='(^|[^A-Za-z0-9])(AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{36}|ghs_[A-Za-z0-9]{36}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{35}|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}|glpat-[A-Za-z0-9_-]{20}|npm_[A-Za-z0-9]{36}|dop_v1_[a-f0-9]{64}|shpat_[a-f0-9]{32}|-----BEGIN [A-Z ]*PRIVATE KEY-----)'
SENSITIVE_FILES='\.env$|\.env\.|\.pem$|\.key$|id_rsa|id_dsa|id_ecdsa|id_ed25519|credentials|\.p12$|\.pfx$|kubeconfig|\.netrc$|\.npmrc$|\.pypirc$'

cd "$TARGET" 2>/dev/null || { echo "❌ Không vào được: $TARGET" >&2; exit 2; }
git rev-parse --git-dir >/dev/null 2>&1 || { echo "❌ Không phải git repo: $TARGET" >&2; exit 2; }

FOUND=0

echo "=== 1. Commit từng chứa secret pattern ==="
# -G: commit nào thay đổi số dòng match pattern; pickaxe trên mọi branch
# Loại trừ fixture/testdata/canary — dữ liệu giả cố ý chứa pattern secret
EXCLUDES=( ':(exclude)*fixture*' ':(exclude)*testdata*' ':(exclude)*test-fixtures*' ':(exclude)*canary*' ':(exclude)*fake*' ':(exclude)*dummy*' ':(exclude)*example*' ':(exclude)*sample*' ':(exclude)*docs/*' ':(exclude)*_docs*' ':(exclude)*_doc_*' ':(exclude)*documentation*' ':(exclude)**/tests/' ':(exclude)**/test/' ':(exclude)**/fixtures/' )
git log --all --oneline -G"($SECRET_GREP)" -- . "${EXCLUDES[@]}" 2>/dev/null | head -20 | while IFS= read -r c; do
  echo "🔴 $c"
done
N1=$(git log --all --oneline -G"($SECRET_GREP)" -- . "${EXCLUDES[@]}" 2>/dev/null | wc -l | tr -d ' ')
[ "$N1" -gt 0 ] && FOUND=1

echo; echo "=== 2. File nhạy cảm từng được commit ==="
git log --all --diff-filter=A --name-only --pretty=format:'%h %ad %s' --date=short \
  -- "*.env" ".env.*" "*.pem" "*.key" "id_rsa*" "id_dsa*" "id_ecdsa*" "id_ed25519*" \
  "*credentials*" "*.p12" "*.pfx" "kubeconfig" ".netrc" ".npmrc" ".pypirc" \
  ':(exclude)*fixture*' ':(exclude)*testdata*' ':(exclude)*canary*' ':(exclude)*fake*' ':(exclude)*example*' ':(exclude)*sample*' 2>/dev/null \
  | grep -vE '^$' | head -30 | while IFS= read -r l; do
  echo "🟡 $l"
done
N2=$(git log --all --diff-filter=A --name-only --pretty=format: -- \
  "*.env" ".env.*" "*.pem" "*.key" "id_rsa*" "*credentials*" "*.p12" "*.pfx" "kubeconfig" ".netrc" ".npmrc" ".pypirc" \
  ':(exclude)*fixture*' ':(exclude)*testdata*' 2>/dev/null | grep -c .)
[ "$N2" -gt 0 ] && FOUND=1

echo; echo "=== 3. Secret còn trong HEAD tree (untracked không tính) ==="
# File nhạy cảm đang tracked trong HEAD
git ls-files 2>/dev/null | grep -iE "$SENSITIVE_FILES" | grep -vE 'env\.example|\.env\.example|example\.|test|fixture|sample|canary|fake|dummy|\.md$' | head -20 | while IFS= read -r f; do
  echo "🔴 tracked: $f"
done

echo "---"
if [ "$FOUND" -eq 1 ]; then
  echo "git-secret-scan: ⚠️ PHÁT HIỆN — secret trong history KHÔNG xóa bằng commit mới."
  echo "Xử lý: rotate secret ngay → git filter-repo/BFG xóa khỏi history → force push."
  exit 1
fi
echo "git-secret-scan: ✅ history sạch"
exit 0
