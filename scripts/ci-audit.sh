#!/usr/bin/env bash
# pan-security: ci-audit.sh — audit CI/CD config (GitHub Actions, GitLab, CircleCI...)
# Attack surface thật: "Comment and Control" đã chiếm CI agent qua public thread.
# Usage: ci-audit.sh <thư-mục|file-ci-config>
set -u

TARGET="${1:-.}"
[ $# -eq 0 ] && { echo "Usage: $0 <dir|file>" >&2; exit 2; }
[ -e "$TARGET" ] || { echo "❌ Không tìm thấy: $TARGET" >&2; exit 2; }

BLOCK=0; WARN=0
b() { echo "🔴 $1"; BLOCK=1; }
w() { echo "🟡 $1"; WARN=1; }

CI_GLOBS='*.yml|*.yaml'
CI_DIRS='.github/workflows|.gitlab-ci.yml|.circleci|azure-pipelines.yml|Jenkinsfile|.buildkite|bitbucket-pipelines.yml|.travis.yml|appveyor.yml|cloudbuild.yaml|.github/actions'

scan_ci_file() {
  local f="$1"
  local base; base=$(basename "$f")
  # Chỉ scan file có vẻ là CI config
  echo "$f" | grep -qiE 'workflows?/|\.gitlab-ci|circleci|azure-pipelines|jenkinsfile|buildkite|bitbucket-pipelines|travis|appveyor|cloudbuild|\.github/actions' || return 0

  # pull_request_target + checkout head = classic privilege escalation
  if grep -qiE 'pull_request_target' "$f" && grep -qiE 'ref:[[:space:]]*.*(head|github\.event\.pull_request\.head)' "$f"; then
    b "$f — pull_request_target checkout HEAD của PR: attacker-controlled code chạy với repo secrets/token"
  elif grep -qiE 'pull_request_target' "$f"; then
    w "$f — pull_request_target: nguy hiểm nếu checkout/chạy code từ PR; kiểm tra kỹ"
  fi

  # Script injection: github.event.* trong run:
  grep -nE 'run:[[:space:]]*\|?[^$]*\$\{\{[[:space:]]*github\.(event\.(issue|pull_request|comment|review|head_commit|head_ref)|head_ref|ref)' "$f" 2>/dev/null | head -5 | while IFS= read -r l; do
    echo "🔴 script injection qua github context: $f :: $(printf '%s' "$l" | cut -c1-140)"
  done
  grep -qE '\$\{\{[[:space:]]*github\.(event\.(issue|pull_request|comment|review|head_commit)|head_ref)' "$f" && { b "$f — untrusted github context trong workflow (script injection risk)"; }

  # curl|sh / wget|sh trong CI
  grep -niE '(curl|wget)[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh' "$f" 2>/dev/null | grep -vE '^[0-9]+:[[:space:]]*#' | head -3 | while IFS= read -r l; do
    echo "🔴 curl|sh trong CI step: $f :: $(printf '%s' "$l" | cut -c1-140)"
  done

  # Action không pin commit SHA (chỉ tag) — supply chain risk
  grep -nE 'uses:[[:space:]]*[^@[:space:]]+@[^[:space:]]+' "$f" 2>/dev/null | grep -vE '@[0-9a-f]{40}' | head -10 | while IFS= read -r l; do
    echo "🟡 action không pin SHA: $f :: $(printf '%s' "$l" | cut -c1-120)"
  done

  # permissions quá rộng
  grep -nE 'permissions:[[:space:]]*(write-all|read-all)' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do
    echo "🟡 permissions rộng: $f :: $(printf '%s' "$l" | cut -c1-120)"
  done
  # Thiếu permissions block hoàn toàn trong workflow có secrets?
  grep -q 'secrets\.' "$f" && ! grep -qE '^permissions:' "$f" && \
    w "$f — workflow dùng secrets nhưng không khai báo permissions (mặc định rộng)"

  # Echo secret ra log
  grep -niE '(echo|print|console\.log)[^|]*\$\{\{[[:space:]]*secrets\.' "$f" 2>/dev/null | head -3 | while IFS= read -r l; do
    echo "🔴 secret in ra log: $f :: $(printf '%s' "$l" | cut -c1-140)"
  done
  grep -qE '(echo|print)[^|]*\$\{\{[[:space:]]*secrets\.' "$f" && b "$f — secrets.* bị echo ra log"

  # Self-hosted runner + pull_request từ fork (risk cao nếu public repo)
  grep -qiE 'runs-on:[[:space:]]*self-hosted' "$f" && grep -qiE 'pull_request' "$f" && \
    w "$f — self-hosted runner + pull_request: fork PR có thể chạy code trên runner của bạn"
}

if [ -f "$TARGET" ]; then
  scan_ci_file "$TARGET"
elif [ -d "$TARGET" ]; then
  while IFS= read -r f; do scan_ci_file "$f"; done < <(find "$TARGET" \( -type d \( -name node_modules -o -name .git -o -name dist -o -name build -o -name .next -o -name vendor -o -name __pycache__ -o -name .venv -o -name venv -o -name Pods -o -name DerivedData -o -name coverage -o -name Library -o -name Temp -o -name obj -o -name .gradle -o -name .idea -o -name .vs -o -name .dart_tool -o -name .build -o -name .expo -o -name .terraform -o -name ".pan-*" -o -name Builds -o -name "*.app" -o -name release -o -name out -o -name target -o -name artifacts -o -name ".output" -o -name ".svelte-kit" -o -name ".angular" \) -prune \) -o -type f \( -name '*.yml' -o -name '*.yaml' -o -name 'Jenkinsfile' -o -name 'cloudbuild.yaml' \) -not -path '*/node_modules/*' -not -path '*/.git/*' -not -path '*/.pan-security/*' -not -path '*/plugins/*/skills/*' -print 2>/dev/null)
else
  echo "❌ Không tìm thấy: $TARGET" >&2; exit 2
fi

echo "---"
echo "ci-audit: xong. BLOCK=privilege escalation rõ | WARN=cần review."
echo "Nhắc: pin action bằng commit SHA, khai báo permissions tối thiểu,"
echo "không để untrusted context trong run:."
[ "$BLOCK" -gt 0 ] && exit 1
exit 0
