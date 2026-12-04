#!/usr/bin/env bash
# pan-security: dep-audit.sh — kiểm tra package trước khi cài
# Chống: slopsquatting (tên ảo AI hay gợi ý), typosquat, package quá mới,
#        postinstall độc, URL-dependency giấu payload.
# Usage: dep-audit.sh <npm|pypi|cargo|go|gem> <package>[@version]
set -u

ECO="${1:-}"; PKG="${2:-}"
[ -z "$ECO" ] || [ -z "$PKG" ] && { echo "Usage: $0 <npm|pypi|cargo|go|gem> <package>" >&2; exit 2; }

SEV_BLOCK=0; SEV_WARN=0
say() { printf '%s\n' "$1"; }
b() { say "🔴 $1"; SEV_BLOCK=1; }
w() { say "🟡 $1"; SEV_WARN=1; }
i() { say "ℹ️  $1"; }

# ---------- NPM ----------
if [ "$ECO" = "npm" ]; then
  NAME="${PKG%%@*}"
  # 1. Package có tồn tại không (chống slopsquatting)
  META=$(npm view "$NAME" --json 2>/dev/null)
  if [ -z "$META" ] || printf '%s' "$META" | grep -q '"error"'; then
    b "Package '$NAME' KHÔNG tồn tại trên npm — có thể là tên AI hallucinate (slopsquatting!) hoặc gõ sai. KHÔNG cài."
    exit 1
  fi
  # 2. Tuổi publish version mới nhất
  MTIME=$(printf '%s' "$META" | python3 -c 'import sys,json; d=json.load(sys.stdin); t=d.get("time",{}); vs=[v for v in d.get("versions",[])]; latest=d.get("dist-tags",{}).get("latest"); print(t.get(latest,""))' 2>/dev/null)
  if [ -n "$MTIME" ]; then
    AGE_D=$(( ( $(date +%s) - $(date -j -f "%Y-%m-%dT%H:%M:%S" "${MTIME%%.*}" +%s 2>/dev/null || echo 0) ) / 86400 ))
    [ "$AGE_D" -lt 0 ] && AGE_D=9999
    if [ "$AGE_D" -lt 7 ]; then w "Version mới nhất publish ${AGE_D} ngày trước (<7 ngày) — package mới, rủi ro cao"
    else i "Version mới nhất publish ${AGE_D} ngày trước"; fi
  fi
  # 3. Maintainers
  MAINT=$(printf '%s' "$META" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(", ".join(m.get("name","") for m in d.get("maintainers",[])))' 2>/dev/null)
  [ -n "$MAINT" ] && i "Maintainers: $MAINT"
  # 4. Scripts nguy hiểm trong package.json của version đó
  SCRIPTS=$(cd "$(mktemp -d)" && npm pack "$NAME" --silent 2>/dev/null | tail -1)
  if [ -n "$SCRIPTS" ] && [ -f "$SCRIPTS" ]; then
    tar -xzf "$SCRIPTS" package/package.json -O 2>/dev/null | python3 -c '
import sys,json
d=json.load(sys.stdin); s=d.get("scripts",{})
bad={k:v for k,v in s.items() if k in ("preinstall","install","postinstall","prepare") and any(x in v for x in ("curl","wget","http","eval","node -e","bash","sh -c"))}
print(json.dumps(bad))' 2>/dev/null | grep -q '{' && \
      w "Package có install script gọi mạng/eval — xem kỹ trước khi cài"
    rm -rf "$(dirname "$SCRIPTS")"
  fi
fi

# ---------- PyPI ----------
if [ "$ECO" = "pypi" ]; then
  NAME="${PKG%%[*<>=!~]*}"
  INFO=$(curl -sf "https://pypi.org/pypi/$NAME/json" 2>/dev/null)
  if [ -z "$INFO" ]; then
    b "Package '$NAME' KHÔNG tồn tại trên PyPI — slopsquatting risk. KHÔNG cài."
    exit 1
  fi
  printf '%s' "$INFO" | python3 -c '
import sys,json,datetime
d=json.load(sys.stdin); rel=d.get("releases",{}); latest=d["info"]["version"]
files=rel.get(latest,[])
if files:
    dt=datetime.datetime.fromisoformat(files[0]["upload_time"].replace("Z","+00:00"))
    age=(datetime.datetime.now(datetime.timezone.utc)-dt).days
    print(f"AGE={age}")
    urls=[f.get("url","") for f in files]
    if any(u for u in urls): pass
' 2>/dev/null | grep '^AGE=' | while IFS='=' read -r k v; do
    if [ "$v" -lt 7 ]; then w "PyPI release mới nhất ${v} ngày trước (<7 ngày)"; else i "PyPI release ${v} ngày trước"; fi
  done
fi

# ---------- Cargo ----------
if [ "$ECO" = "cargo" ]; then
  NAME="${PKG%%=*}"
  INFO=$(curl -sf "https://crates.io/api/v1/crates/$NAME" 2>/dev/null)
  [ -z "$INFO" ] && { b "Crate '$NAME' không tồn tại — slopsquatting risk"; exit 1; }
  DL=$(printf '%s' "$INFO" | python3 -c 'import sys,json;print(json.load(sys.stdin)["crate"]["downloads"])' 2>/dev/null)
  [ -n "$DL" ] && [ "$DL" -lt 100 ] && w "Crate chỉ có $DL downloads — rất mới/ít người dùng"
  i "Crate downloads: ${DL:-?}"
fi

# ---------- Go ----------
if [ "$ECO" = "go" ]; then
  PATH_P="${PKG#*/}"; [ "$PATH_P" = "$PKG" ] && PATH_P="$PKG"
  # proxy.golang.org list endpoint
  LIST=$(curl -sf "https://proxy.golang.org/$(echo "$PKG" | sed 's/\([A-Z]\)/!\l\1/g')/@latest" 2>/dev/null)
  [ -z "$LIST" ] && { b "Go module '$PKG' không resolve được — kiểm tra lại tên"; exit 1; }
  i "Go module resolve OK"
fi

# ---------- Generic checks cho mọi ecosystem ----------
# Typosquat: cảnh báo tên quá ngắn/lạ so với phổ biến — heuristic đơn giản
case "$PKG" in
  *"-js"|*"-py"|*"-go") w "Tên package có hậu tố ecosystem — kiểm tra đây có phải package cầu nối không chính thức";;
esac

# URL-dependency warning (npm "pkg": "https://...")
case "$PKG" in
  http://*|https://*|git+*|github:*) w "URL/git dependency — payload có thể giấu ngoài registry, static scanner không thấy. Verify checksum/source.";;
esac

echo "---"
[ "$SEV_BLOCK" -eq 1 ] && { echo "dep-audit: BLOCK"; exit 1; }
[ "$SEV_WARN" -eq 1 ] && { echo "dep-audit: WARN — đọc kỹ trước khi cài"; exit 0; }
echo "dep-audit: OK"
exit 0
