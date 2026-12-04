#!/usr/bin/env bash
# pan-security: sast-bridge.sh — cầu nối SAST tool thật nếu máy có cài
# owasp-scan là lớp sàng regex nhanh; SAST (semgrep/bandit/gitleaks...) sâu hơn.
# Tự detect tool nào có → chạy → tổng hợp. Tool nào không có → skip, không fail.
# Usage: sast-bridge.sh <path> [--install] [--json-out]
# --install: tự bootstrap venv riêng tại ~/.local/share/pan-security/venv
#            và cài semgrep + bandit (không cần sudo, không đụng system python)
# Exit: 0 = sạch/không tool; 1 = có findings; 2 = usage
set -u

PSTOOLS="$HOME/.local/share/pan-security/venv/bin"
TARGET=""
INSTALL=0
for a in "$@"; do
  case "$a" in
    --install) INSTALL=1;;
    -*) ;;
    *) [ -z "$TARGET" ] && TARGET="$a";;
  esac
done

if [ "$INSTALL" -eq 1 ]; then
  command -v python3 >/dev/null 2>&1 || { echo "❌ Cần python3 để cài SAST tools" >&2; exit 2; }
  mkdir -p "$HOME/.local/share/pan-security"
  [ -x "$PSTOOLS/pip" ] || python3 -m venv "$HOME/.local/share/pan-security/venv"
  echo "→ cài semgrep + bandit vào $HOME/.local/share/pan-security/venv (lần đầu hơi lâu)..."
  "$PSTOOLS/pip" install -q --upgrade pip
  "$PSTOOLS/pip" install -q semgrep bandit
  echo "✅ xong. sast-bridge sẽ tự dùng tools này."
  exit 0
fi

TARGET="${TARGET:-.}"
[ -e "$TARGET" ] || { echo "❌ Không tìm thấy: $TARGET" >&2; exit 2; }

TMPD=$(mktemp -d -t pansast.XXXXXX)
trap 'rm -rf "$TMPD"' EXIT

FOUND=0
# Tool resolution: PATH trước, rồi venv riêng của pan-security
have() {
  command -v "$1" >/dev/null 2>&1 && return 0
  [ -x "$PSTOOLS/$1" ]
}
tool() { command -v "$1" 2>/dev/null || { [ -x "$PSTOOLS/$1" ] && echo "$PSTOOLS/$1"; }; }

count_json() { # đếm .results trong file json (nếu có python3)
  python3 -c 'import json,sys
try:
  d=json.load(open(sys.argv[1])); r=d.get("results",d if isinstance(d,list) else [])
  print(len(r))
except Exception: print("?")' "$1" 2>/dev/null || echo "?"
}

echo "=== SAST-BRIDGE: $TARGET ==="

# ---------- semgrep / opengrep ----------
if have semgrep || have opengrep; then
  SG=$(tool semgrep || tool opengrep)
  echo "→ $SG"
  OUT="$TMPD/semgrep.json"
  # p/default = ruleset OWASP-ish; --error exit!=0 khi có finding
  timeout 600 "$SG" scan --config=p/default --json --quiet --no-git-ignore "$TARGET" >"$OUT" 2>"$TMPD/semgrep.err" || true
  N=$(count_json "$OUT")
  if [ "$N" != "?" ] && [ "$N" != "0" ]; then
    echo "🔴 semgrep: $N findings"
    python3 - "$OUT" <<'PY' 2>/dev/null || head -20 "$OUT"
import json,sys
d=json.load(open(sys.argv[1]))
for r in d.get("results",[])[:15]:
    print("   %s:%s [%s] %s" % (r.get("path","?"), r.get("start",{}).get("line","?"),
          r.get("check_id","?"), r.get("extra",{}).get("message","")[:100]))
PY
    FOUND=1
  elif [ "$N" = "0" ]; then
    echo "🟢 semgrep: 0 findings"
  else
    echo "🟡 semgrep: không parse được output (timeout/lỗi — repo lớn?)"
    tail -5 "$TMPD/semgrep.err" 2>/dev/null | sed 's/^/   /'
  fi
else
  echo "ℹ️  semgrep/opengrep không cài — chạy: sast-bridge.sh <path> --install"
fi

# ---------- bandit (python) ----------
if have bandit; then
  echo "→ bandit"
  OUT="$TMPD/bandit.json"
  BANDIT=$(tool bandit)
  # bandit -x chỉ hiểu path prefix, KHÔNG hiểu glob ** — phải liệt kê
  # thật các thư mục venv/site-packages/node_modules ở mọi độ sâu
  EXCL=$(find "$TARGET" \( -type d \( -name .venv -o -name venv -o -name env -o -name site-packages -o -name node_modules -o -name .git -o -name dist -o -name build -o -name __pycache__ -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" \) -prune \) -print 2>/dev/null | paste -sd, -)
  "$BANDIT" -r "$TARGET" ${EXCL:+-x "$EXCL"} -f json -q --skip B101,B601,B603,B607 2>/dev/null >"$OUT" || true
  N=$(count_json "$OUT")
  # bandit json: {"results":[...]} — count_json đọc .results ✓
  if [ "$N" != "?" ] && [ "$N" != "0" ]; then
    echo "🔴 bandit: $N findings"
    python3 - "$OUT" <<'PY' 2>/dev/null || true
import json,sys
d=json.load(open(sys.argv[1]))
for r in d.get("results",[])[:15]:
    print("   %s:%s [%s] %s" % (r.get("filename","?"), r.get("line_number","?"),
          r.get("test_id","?"), r.get("issue_text","")[:100]))
PY
    FOUND=1
  elif [ "$N" = "0" ]; then
    echo "🟢 bandit: 0 findings"
  fi
else
  echo "ℹ️  bandit không cài — chạy: sast-bridge.sh <path> --install"
fi

# ---------- gitleaks (secrets sâu, có verify) ----------
if have gitleaks; then
  echo "→ gitleaks"
  OUT="$TMPD/gitleaks.json"
  GITLEAKS=$(tool gitleaks)
  if [ -d "$TARGET/.git" ]; then
    "$GITLEAKS" detect --source "$TARGET" --report-format json --report-path "$OUT" --no-banner --exit-code 0 >/dev/null 2>&1 || true
  else
    "$GITLEAKS" dir "$TARGET" --report-format json --report-path "$OUT" --no-banner >/dev/null 2>&1 || \
    "$GITLEAKS" detect --source "$TARGET" --no-git --report-format json --report-path "$OUT" --no-banner >/dev/null 2>&1 || true
  fi
  N=$(count_json "$OUT")
  if [ "$N" != "?" ] && [ "$N" != "0" ]; then
    echo "🔴 gitleaks: $N potential secrets"
    python3 - "$OUT" <<'PY' 2>/dev/null || true
import json,sys
for r in json.load(open(sys.argv[1]))[:15]:
    print("   %s:%s [%s] verified=%s" % (r.get("File","?"), r.get("StartLine","?"),
          r.get("RuleID","?"), r.get("Verified",False)))
PY
    FOUND=1
  elif [ "$N" = "0" ]; then
    echo "🟢 gitleaks: 0 findings"
  fi
else
  echo "ℹ️  gitleaks không cài — bỏ qua"
fi

echo "---"
if [ "$FOUND" -eq 0 ]; then
  echo "sast-bridge: ✅ sạch hoặc không có tool nào"
  exit 0
fi
echo "sast-bridge: ⚠️ có findings — ưu tiên cao hơn regex scan"
exit 1
