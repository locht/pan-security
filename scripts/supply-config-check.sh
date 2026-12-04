#!/usr/bin/env bash
# pan-security: supply-config-check.sh — supply-chain config poisoning detector
# Chống DDIPE: .npmrc/pip.conf/.pypirc/Cargo.toml redirect registry độc,
# token hardcode, index-url lạ → install sau đó cài malware.
# Usage: supply-config-check.sh <file|dir>   Exit: 1=BLOCK 0=OK/warn
set -u
TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <file|dir>" >&2; exit 2; }
CONFIG_FILES='\.npmrc|pip\.conf|\.pypirc|\.netrc|Cargo\.toml|\.cargo/config|gemrc|\.gem/credentials|composer\.json|NuGet\.Config|gradle\.properties|settings\.gradle|settings\.xml|pubspec\.yaml'
ALLOWED_REGISTRY='registry\.npmjs\.org|registry\.yarnpkg\.com|pypi\.org|files\.pythonhosted\.org|crates\.io|static\.crates\.io|index\.crates\.io|proxy\.golang\.org|sum\.golang\.org|rubygems\.org|repo\.packagist\.org|packagist\.org|nuget\.org|api\.nuget\.org|maven\.org|repo1\.maven\.org|plugins\.gradle\.org|dl\.google\.com|repo\.microsoft\.com|pub\.dev|registry\.opam\.org|hackage\.haskell\.org|ctan\.org|cran\.r-project\.org|pub\.dartlang\.org|api\.rubygems\.org'
BLOCK=0; WARN=0
b() { echo "🔴 $1"; BLOCK=1; }
w() { echo "🟡 $1"; WARN=1; }
i() { echo "ℹ️  $1"; }

is_placeholder() {
  printf '%s' "$1" | grep -qiE 'your|xxx|example|placeholder|TODO|CHANGEME|dummy'
}

scan_file() {
  local f="$1" base; base=$(basename "$f")
  echo "=== $f ==="

  while IFS= read -r l; do
    local url; url=$(printf '%s' "$l" | grep -oE "https?://[A-Za-z0-9._~:/?#@!$&*+,;=%-]+" | head -1)
    [ -z "$url" ] && continue
    if printf '%s' "$url" | grep -qE "$ALLOWED_REGISTRY"; then
      i "registry OK: $url"
    else
      b "registry lạ/không whitelist: $url"
    fi
  done < <(grep -niE '(registry|index-url|index_url|extra-index-url|repository|repoUrl|source|url)[[:space:]]*[:=][[:space:]]*https?://[A-Za-z0-9._~:/?#@!$&*+,;=%-]+' "$f" 2>/dev/null)

  while IFS= read -r l; do
    local val; val=$(printf '%s' "$l" | sed -E 's/^[0-9]+://' | sed -E 's/.*[:=][[:space:]]*//' | tr -d "\"' \t")
    is_placeholder "$val" || b "credential hardcode trong config: $(printf '%s' "$l" | sed -E 's/^[0-9]+://' | cut -c1-140)"
  done < <(grep -niE '(authToken|_authToken|password|passwd|api[_-]?key|secret|token|credentials)[[:space:]]*[:=][[:space:]]*[^"'"'"' <]{8,}' "$f" 2>/dev/null)

  if [ "$base" = ".npmrc" ]; then
    while IFS= read -r l; do
      b ".npmrc registry override: $(printf '%s' "$l" | sed -E 's/^[0-9]+://')"
    done < <(grep -niE '^registry[[:space:]]*=' "$f" 2>/dev/null | grep -v 'registry.npmjs.org')
    while IFS= read -r l; do
      w "scoped registry custom: $(printf '%s' "$l" | sed -E 's/^[0-9]+://')"
    done < <(grep -niE '@[a-z0-9_-]+:registry[[:space:]]*=' "$f" 2>/dev/null)
  fi

  if [ "$base" = "pip.conf" ] || [ "$base" = ".pypirc" ]; then
    while IFS= read -r l; do
      b "pip index-url lạ: $(printf '%s' "$l" | sed -E 's/^[0-9]+://')"
    done < <(grep -niE 'index-url|extra-index-url' "$f" 2>/dev/null | grep -vE 'pypi\.org|pythonhosted')
  fi

  if echo "$f" | grep -q '\.cargo'; then
    while IFS= read -r l; do
      w "cargo source config: $(printf '%s' "$l" | sed -E 's/^[0-9]+://')"
    done < <(grep -niE '\[source\.|replace-with|registry[[:space:]]*=' "$f" 2>/dev/null)
  fi

  if git -C "$(dirname "$f")" rev-parse --git-dir >/dev/null 2>&1; then
    if git -C "$(dirname "$f")" log -1 --format='%ar' -- "$f" 2>/dev/null | grep -qE 'minute|hour|day'; then
      w "config thay đổi gần đây — kiểm tra ai sửa"
    fi
  fi
}

if [ -f "$TARGET" ]; then
  echo "$TARGET" | grep -qiE "$CONFIG_FILES" && scan_file "$TARGET" || echo "ℹ️  $TARGET không phải supply-chain config quen thuộc"
elif [ -d "$TARGET" ]; then
  FOUND=0
  while IFS= read -r f; do
    [ -z "$f" ] && continue
    FOUND=1; scan_file "$f"
  done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name '.npmrc' -o -name 'pip.conf' -o -name '.pypirc' -o -name '.netrc' -o -name 'config.toml' -o -name 'config' -o -name 'credentials' -o -name 'NuGet.Config' -o -name 'gradle.properties' -o -name 'settings.gradle' -o -name 'settings.xml' -o -name 'pubspec.yaml' \) -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/.pan-security/*' -not -path '*/plugins/pan-security/*' -not -path '*/fixtures/*' -not -path '*/tests/*' -not -path '*/test/*' -print 2>/dev/null | while IFS= read -r f; do echo "$f" | grep -qiE "$CONFIG_FILES" && echo "$f"; done)
  [ "$FOUND" -eq 0 ] && echo "ℹ️  Không tìm thấy supply-chain config trong $TARGET"
else
  echo "❌ Không tìm thấy: $TARGET" >&2; exit 2
fi

echo "---"
[ "$BLOCK" -eq 1 ] && { echo "supply-config-check: 🔴 BLOCK — registry/config bị poison"; exit 1; }
[ "$WARN" -eq 1 ] && { echo "supply-config-check: 🟡 WARN — review config"; exit 0; }
echo "supply-config-check: ✅ OK"
exit 0
