#!/usr/bin/env bash
set -euo pipefail

SKILL_ID="031"
SKILL_SLUG="api-jwt-oauth2-oidc-rbac"
REPO_URL="https://github.com/vbc-official/api-jwt-oauth2-oidc-rbac.git"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

show_help() {
  cat <<EOF
Usage: bash scripts/quickstart.sh [--info | --inputs | --checklist | --template FILE | --validate FILE | --install DIR]
Skill: [${SKILL_ID}] ${SKILL_SLUG}
EOF
}

show_info() {
  printf 'Skill ID: %s\n' "${SKILL_ID}"
  printf 'Slug:     %s\n' "${SKILL_SLUG}"
  printf 'Repo:     %s\n' "${REPO_URL}"
}

show_inputs() {
  printf 'Required inputs for %s:\n' "${SKILL_SLUG}"
  printf '  - %s: %s\n' "Identity Provider" "OIDC issuer URL, JWKS endpoint, supported grant types (Authorization Code + PKCE, Client Credentials)."
  printf '  - %s: %s\n' "Role & Permission Matrix" "Roles (owner, admin, member, viewer) mapped to granular action:resource permissions."
  printf '  - %s: %s\n' "Token Storage Model" "HttpOnly SameSite cookies for web BFF vs Bearer headers for mobile/M2M clients."
  printf '  - %s: %s\n' "Revocation Needs" "Whether immediate session/permission revocation is required before JWT expiry."
}

show_checklist() {
  printf 'Verification checklist for %s:\n' "${SKILL_SLUG}"
  printf '%s\n' "1. [ ] JWT verification middleware with JWKS caching, algorithm allowlist, and strict iss/aud/exp validation."
  printf '%s\n' "2. [ ] RBAC permission matrix and route-level authorization guards."
  printf '%s\n' "3. [ ] Refresh token rotation store with reuse detection (if first-party auth)."
  printf '%s\n' "4. [ ] Automated security test suite covering 401, 403, and IDOR scenarios."
}

MODE="${1:---info}"
case "${MODE}" in
  --help|-h) show_help ;;
  --info) show_info ;;
  --inputs) show_inputs ;;
  --checklist) show_checklist ;;
  --template)
    OUT_FILE="${2:-input-template.json}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --template "${OUT_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --template "${OUT_FILE}"; fi
    ;;
  --validate)
    IN_FILE="${2:?Missing input JSON file path}"
    if command -v python >/dev/null 2>&1; then python "${SCRIPT_DIR}/run_skill.py" --validate "${IN_FILE}"; else node "${SCRIPT_DIR}/validate_skill.js" --validate "${IN_FILE}"; fi
    ;;
  --install)
    TARGET_DIR="${2:-.agents/skills/${SKILL_SLUG}}"
    git clone "${REPO_URL}" "${TARGET_DIR}"
    ;;
  *)
    show_help
    exit 1
    ;;
esac
