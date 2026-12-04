#!/usr/bin/env bash
# pan-security: release.sh — auto bump version + commit + tag + push GitHub
# Usage:
#   tools/release.sh              auto: patch bump (1.1.2 → 1.1.3)
#   tools/release.sh minor        1.1.2 → 1.2.0
#   tools/release.sh major        1.1.2 → 2.0.0
#   tools/release.sh v1.2.3       set version cụ thể
#   tools/release.sh --dry-run    chỉ xem sẽ làm gì, không commit/push
#
# Flow: đọc VERSION → bump → cập nhật plugin.json →
#       git add -A → commit "release vX.Y.Z" → tag vX.Y.Z → push master + tag.
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || exit 2

BUMP="patch"; DRY=0; EXPLICIT=""
for a in "$@"; do
  case "$a" in
    --dry-run) DRY=1 ;;
    patch|minor|major) BUMP="$a" ;;
    v[0-9]*|[0-9]*) EXPLICIT="${a#v}" ;;
    *) echo "❌ Tham số lạ: $a" >&2; exit 2 ;;
  esac
done

[ -f VERSION ] || { echo "❌ Thiếu VERSION" >&2; exit 2; }
CUR=$(tr -d '[:space:]' < VERSION)
IFS='.' read -r MAJ MIN PAT <<< "$CUR"
case "$BUMP" in
  major) NEW="$((MAJ+1)).0.0" ;;
  minor) NEW="$MAJ.$((MIN+1)).0" ;;
  *)     NEW="$MAJ.$MIN.$((PAT+1))" ;;
esac
[ -n "$EXPLICIT" ] && NEW="$EXPLICIT"

echo "=== pan-security release ==="
echo "Version: $CUR → $NEW  (mode: ${EXPLICIT:-$BUMP})"

if [ "$DRY" -eq 1 ]; then
  echo "[dry-run] sẽ: ghi VERSION=$NEW → cập nhật plugin.json → commit → tag v$NEW → push master"
  git status --short | head -10
  exit 0
fi

# 1. version mới
echo "$NEW" > VERSION

# 2. cập nhật version trong plugin.json của repo
PJ="plugins/pan-security/.claude-plugin/plugin.json"
if [ -f "$PJ" ]; then
  perl -pi -e "s/\"version\": \"[0-9.]+\"/\"version\": \"$NEW\"/" "$PJ"
fi

# 3. commit + tag + push
git add -A
if git diff --cached --quiet; then
  echo "ℹ️  Không có thay đổi nào để commit."
else
  git commit -qm "release v$NEW" && echo "✅ commit release v$NEW"
fi

git tag -f "v$NEW" && echo "✅ tag v$NEW"
git push origin master 2>&1 | tail -2
# force-update tag: an toàn khi history bị wipe/rebase, tag release là của mình
git push -f origin "refs/tags/v$NEW" 2>&1 | tail -2

echo ""
echo "🎉 Đã release v$NEW → GitHub Release sẽ tự tạo qua workflow"
echo "   https://github.com/locht/pan-security/releases"
