#!/usr/bin/env python3
"""Python runner and input validator for api-jwt-oauth2-oidc-rbac."""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

SKILL_SPEC: Dict[str, Any] = json.loads(r"""{
  "id": "031",
  "slug": "api-jwt-oauth2-oidc-rbac",
  "title": "Authentication and Authorization with OAuth2, OIDC, JWT, and RBAC",
  "description": "Implements secure authentication and fine-grained authorization using OAuth2/OIDC flows, asymmetric JWT verification with JWKS rotation, refresh token rotation, and RBAC/ABAC policy enforcement.",
  "category": "Backend & API Architecture",
  "language": "en",
  "nd30Compliant": false,
  "inputsRequired": [
    {
      "field": "Identity Provider",
      "detail": "OIDC issuer URL, JWKS endpoint, supported grant types (Authorization Code + PKCE, Client Credentials)."
    },
    {
      "field": "Role & Permission Matrix",
      "detail": "Roles (owner, admin, member, viewer) mapped to granular action:resource permissions."
    },
    {
      "field": "Token Storage Model",
      "detail": "HttpOnly SameSite cookies for web BFF vs Bearer headers for mobile/M2M clients."
    },
    {
      "field": "Revocation Needs",
      "detail": "Whether immediate session/permission revocation is required before JWT expiry."
    }
  ],
  "workflowSteps": [
    {
      "stepTitle": "Configure OAuth2/OIDC Flows Securely",
      "actions": [
        "Enforce Authorization Code Flow with PKCE (S256) for public/SPA/mobile clients; disable Implicit and ROPC grants.",
        "Validate state and nonce parameters strictly to prevent CSRF and replay attacks."
      ]
    },
    {
      "stepTitle": "Implement Strict JWT Verification",
      "actions": [
        "Verify signatures using asymmetric keys (RS256/ES256/EdDSA) fetched from the JWKS URI with kid-based caching and automatic key rotation.",
        "Explicitly allowlist algorithms and validate iss, aud, exp, and nbf claims with bounded clock skew (<= 30 seconds)."
      ]
    },
    {
      "stepTitle": "Design RBAC Permission Middleware",
      "actions": [
        "Model permissions as action:resource strings (for example, invoices:write) rather than hardcoding role names in business handlers.",
        "Combine role permissions with resource-ownership/tenant checks to prevent Horizontal Privilege Escalation (IDOR)."
      ]
    },
    {
      "stepTitle": "Implement Refresh Token Rotation & Revocation",
      "actions": [
        "Store hashed refresh tokens in the database with family_id and used_at; revoke the entire token family if a rotated token is reused.",
        "Maintain a short-TTL Redis denylist for jti if immediate logout or role-demotion revocation is required."
      ]
    },
    {
      "stepTitle": "Verify Security Boundaries with Negative Tests",
      "actions": [
        "Test alg=none, wrong audience, expired tokens, and tampered claims to ensure 401 Unauthorized.",
        "Test cross-tenant resource IDs and insufficient role scopes to ensure 403 Forbidden."
      ]
    }
  ],
  "rules": [
    "Never accept alg: none or dynamically trust the token's alg header without an explicit server-side algorithm allowlist.",
    "Always verify both iss (issuer) and aud (audience) on every JWT; a valid token from another app must be rejected.",
    "Check resource ownership (resource.tenant_id === caller.tenant_id) on every single-item read/write, not just collection endpoints."
  ],
  "pitfalls": [
    "Storing long-lived JWTs in localStorage for web apps, exposing them to any XSS vulnerability.",
    "Checking role === 'admin' on the route without verifying the user belongs to the target organization/tenant.",
    "Putting sensitive PII or mutable fine-grained permissions inside a 24-hour JWT that cannot be invalidated quickly."
  ],
  "checklist": [
    "JWT verification middleware with JWKS caching, algorithm allowlist, and strict iss/aud/exp validation.",
    "RBAC permission matrix and route-level authorization guards.",
    "Refresh token rotation store with reuse detection (if first-party auth).",
    "Automated security test suite covering 401, 403, and IDOR scenarios."
  ]
}""")


def build_template() -> Dict[str, str]:
    """Create starter JSON keyed by every required field."""
    return {item["field"]: "" for item in SKILL_SPEC["inputsRequired"]}


def validate_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Validate input JSON against required fields."""
    missing: List[str] = []
    present: List[str] = []
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        val = payload.get(field)
        if val is None or (isinstance(val, str) and not val.strip()):
            missing.append(field)
        else:
            present.append(field)
    total = len(SKILL_SPEC["inputsRequired"])
    score = round((len(present) / total) * 100, 1) if total else 100.0
    return {
        "skill": SKILL_SPEC["slug"],
        "ready": len(missing) == 0,
        "readinessPercent": score,
        "presentFields": present,
        "missingFields": missing,
    }


def render_runbook(payload: Dict[str, Any]) -> str:
    """Render structured Markdown runbook from supplied inputs."""
    lines = [
        f"# Runbook: [{SKILL_SPEC['id']}] {SKILL_SPEC['title']}",
        f"- Category: {SKILL_SPEC['category']}",
        "",
        "## Provided Inputs",
    ]
    for item in SKILL_SPEC["inputsRequired"]:
        field = item["field"]
        lines.append(f"- **{field}**: {payload.get(field, '<missing>')}")
    lines.append("")
    lines.append("## Workflow Steps")
    for idx, step in enumerate(SKILL_SPEC["workflowSteps"], start=1):
        lines.append(f"{idx}. **{step['stepTitle']}**")
        for act in step["actions"]:
            lines.append(f"   - {act}")
    lines.append("")
    lines.append("## Checklist")
    for chk in SKILL_SPEC["checklist"]:
        lines.append(f"- [ ] {chk}")
    return "\n".join(lines)


def export_markdown_report(payload: Dict[str, Any], out_path: Path) -> None:
    """Write a complete Markdown audit and checklist report to disk."""
    validation = validate_payload(payload)
    sections = [
        render_runbook(payload),
        "",
        "## Readiness Assessment",
        f"- Ready: {validation['ready']}",
        f"- Readiness Score: {validation['readinessPercent']}%",
        f"- Missing Fields: {', '.join(validation['missingFields']) or 'None'}",
        "",
        "## Key Rules & Guardrails",
    ]
    for rule in SKILL_SPEC["rules"]:
        sections.append(f"- {rule}")
    sections.append("")
    sections.append("## Common Pitfalls")
    for pitfall in SKILL_SPEC["pitfalls"]:
        sections.append(f"- {pitfall}")
    out_path.write_text("\n".join(sections) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Runner for {SKILL_SPEC['slug']}")
    parser.add_argument("--info", action="store_true")
    parser.add_argument("--checklist", action="store_true")
    parser.add_argument("--template", metavar="FILE")
    parser.add_argument("--validate", metavar="FILE")
    parser.add_argument("--runbook", metavar="FILE")
    args = parser.parse_args()

    if args.template:
        out_path = Path(args.template)
        out_path.write_text(json.dumps(build_template(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"Wrote starter input template to {out_path}")
        return 0
    if args.validate:
        data = json.loads(Path(args.validate).read_text(encoding="utf-8"))
        report = validate_payload(data)
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return 0 if report["ready"] else 2
    if args.runbook:
        data = json.loads(Path(args.runbook).read_text(encoding="utf-8"))
        print(render_runbook(data))
        return 0
    if args.checklist:
        for idx, chk in enumerate(SKILL_SPEC["checklist"], start=1):
            print(f"{idx}. [ ] {chk}")
        return 0

    print(json.dumps({
        "id": SKILL_SPEC["id"],
        "slug": SKILL_SPEC["slug"],
        "title": SKILL_SPEC["title"],
        "category": SKILL_SPEC["category"],
        "requiredInputCount": len(SKILL_SPEC["inputsRequired"]),
        "workflowStepCount": len(SKILL_SPEC["workflowSteps"]),
    }, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
