#!/usr/bin/env bash
# pan-security — bootstrap installer, KHÔNG cần clone repo
#
# Cách dùng (khuyên dùng — 1 lệnh):
#   curl -fsSL https://raw.githubusercontent.com/locht/pan-security/main/install.sh \
#     | bash -s -- /path/to/project [--minimal] [--hook]
#
# Chạy từ checkout local (dev):
#   PAN_SECURITY_SRC=/path/to/pan-security bash install.sh /path/to/project
#
# Biến môi trường tuỳ chọn:
#   PAN_SECURITY_REPO  repo GitHub (mặc định locht/pan-security)
#   PAN_SECURITY_REF   branch/tag (mặc định: main, fallback master)
#   PAN_SECURITY_HOME  thư mục cache (mặc định ~/.local/share/pan-security)
set -eu

REPO="${PAN_SECURITY_REPO:-locht/pan-security}"
CACHE="${PAN_SECURITY_HOME:-$HOME/.local/share/pan-security}/repo"

# Dev override: chạy thẳng từ checkout local, không tải gì
if [ -n "${PAN_SECURITY_SRC:-}" ] && [ -f "$PAN_SECURITY_SRC/tools/install.sh" ]; then
  exec bash "$PAN_SECURITY_SRC/tools/install.sh" "$@"
fi

mkdir -p "$CACHE"
TARBALL="$(mktemp /tmp/pan-security-XXXXXX.tar.gz)"
trap 'rm -f "$TARBALL"' EXIT

# Thử lần lượt: ref chỉ định (head rồi tag), main, master.
# Muốn pin bản cố định: PAN_SECURITY_REF=v1.0.0 bash install.sh ...
DOWNLOADED=""
if [ -n "${PAN_SECURITY_REF:-}" ]; then REFS="$PAN_SECURITY_REF"; else REFS="master main"; fi
for ref in $REFS; do
  for kind in heads tags; do
    echo "⬇️  Tải $REPO ($kind/$ref) ..."
    if curl -fsSL "https://codeload.github.com/$REPO/tar.gz/refs/$kind/$ref" -o "$TARBALL" 2>/dev/null; then
      DOWNLOADED="$kind/$ref"; break 2
    fi
  done
done
[ -n "$DOWNLOADED" ] || { echo "❌ Không tải được $REPO (repo private hoặc sai tên?)" >&2; exit 1; }

rm -rf "$CACHE.tmp"
mkdir -p "$CACHE.tmp"
tar -xzf "$TARBALL" -C "$CACHE.tmp" --strip-components=1
rm -rf "$CACHE"
mv "$CACHE.tmp" "$CACHE"

echo "✅ Đã cache pan-security@$DOWNLOADED → $CACHE"
exec bash "$CACHE/tools/install.sh" "$@"
