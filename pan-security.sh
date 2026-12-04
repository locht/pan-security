#!/usr/bin/env bash
# pan-security: entry point duy nhất — dispatcher tới các scanner
# Usage:
#   ./pan-security.sh scan <path>        repo-scan tổng hợp
#   ./pan-security.sh secret <path>      quét secret
#   ./pan-security.sh inject <file>      check prompt injection
#   ./pan-security.sh exec "<lệnh>"      check lệnh shell nguy hiểm
#   ./pan-security.sh deps <eco> <pkg>   audit package
#   ./pan-security.sh crypto <path>      inventory crypto + PQC
#   ./pan-security.sh memory <path>      memory poisoning check
#   ./pan-security.sh mcp <path>         MCP config audit
#   ./pan-security.sh skill <dir>        audit skill/plugin trước khi cài
#   ./pan-security.sh hook <path>        audit hook config
#   ./pan-security.sh supply <path>      registry/config supply chain
#   ./pan-security.sh owasp <path>       lỗ hổng code OWASP (SQLi/XSS/CORS...)
#   ./pan-security.sh ci <path>          audit CI/CD config
#   ./pan-security.sh gitsecret <path>   secret trong git history
#   ./pan-security.sh sast <path>        SAST thật nếu có semgrep/bandit/gitleaks
#   ./pan-security.sh osv <path>         CVE check qua OSV.dev (auto-update)
#   ./pan-security.sh test               chạy test suite
set -u
ROOT="$(cd "$(dirname "$0")" && pwd)"
S="$ROOT/scripts"

cmd="${1:-help}"; shift 2>/dev/null || true

case "$cmd" in
  scan)    exec bash "$S/repo-scan.sh" "$@" ;;
  secret)  exec bash "$S/secret-scan.sh" "$@" ;;
  inject)  exec bash "$S/injection-scan.sh" "$@" ;;
  exec)    exec bash "$S/safe-exec-check.sh" "$@" ;;
  deps)    exec bash "$S/dep-audit.sh" "$@" ;;
  crypto)  exec bash "$S/crypto-inventory.sh" "$@" ;;
  memory)  exec bash "$S/memory-audit.sh" "$@" ;;
  mcp)     exec bash "$S/mcp-audit.sh" "$@" ;;
  skill)   exec bash "$S/skill-audit.sh" "$@" ;;
  hook)    exec bash "$S/hook-audit.sh" "$@" ;;
  supply)  exec bash "$S/supply-config-check.sh" "$@" ;;
  owasp)   exec bash "$S/owasp-scan.sh" "$@" ;;
  ci)      exec bash "$S/ci-audit.sh" "$@" ;;
  gitsecret) exec bash "$S/git-secret-scan.sh" "$@" ;;
  sast)     exec bash "$S/sast-bridge.sh" "$@" ;;
  osv)      exec bash "$S/osv-check.sh" "$@" ;;
  test)    exec bash "$ROOT/tests/run-tests.sh" ;;
  *)       sed -n '2,20p' "$0"; exit "${1:+0}" || exit 0 ;;
esac
