import fs from "node:fs";
import path from "node:path";

export interface SkillInputSpec {
  field: string;
  detail: string;
}

export interface WorkflowStepSpec {
  stepTitle: string;
  actions: string[];
}

export interface SkillSpecification {
  id: string;
  slug: string;
  title: string;
  description: string;
  category: string;
  language: string;
  inputsRequired: SkillInputSpec[];
  workflowSteps: WorkflowStepSpec[];
  rules: string[];
  pitfalls: string[];
  checklist: string[];
}

export interface ValidationSummary {
  slug: string;
  ready: boolean;
  readinessPercent: number;
  presentFields: string[];
  missingFields: string[];
}

export const SKILL_SPEC: SkillSpecification = {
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
};

export function createInputTemplate(): Record<string, string> {
  const template: Record<string, string> = {};
  for (const item of SKILL_SPEC.inputsRequired) {
    template[item.field] = "";
  }
  return template;
}

export function validateSkillInput(payload: Record<string, unknown>): ValidationSummary {
  const presentFields: string[] = [];
  const missingFields: string[] = [];
  for (const item of SKILL_SPEC.inputsRequired) {
    const raw = payload[item.field];
    const hasValue = raw !== undefined && raw !== null && String(raw).trim().length > 0;
    if (hasValue) presentFields.push(item.field);
    else missingFields.push(item.field);
  }
  const total = SKILL_SPEC.inputsRequired.length;
  const readinessPercent = total > 0 ? Math.round((presentFields.length / total) * 1000) / 10 : 100;
  return { slug: SKILL_SPEC.slug, ready: missingFields.length === 0, readinessPercent, presentFields, missingFields };
}

function runCli(): void {
  const args = process.argv.slice(2);
  if (args.includes("--checklist")) {
    console.log(SKILL_SPEC.checklist.map((item, idx) => `${idx + 1}. [ ] ${item}`).join("\n"));
    return;
  }
  const tplIdx = args.indexOf("--template");
  if (tplIdx !== -1 && args[tplIdx + 1]) {
    const outPath = path.resolve(args[tplIdx + 1]);
    fs.writeFileSync(outPath, JSON.stringify(createInputTemplate(), null, 2) + "\n", "utf8");
    console.log("Wrote template:", outPath);
    return;
  }
  const valIdx = args.indexOf("--validate");
  if (valIdx !== -1 && args[valIdx + 1]) {
    const parsed = JSON.parse(fs.readFileSync(path.resolve(args[valIdx + 1]), "utf8")) as Record<string, unknown>;
    const result = validateSkillInput(parsed);
    console.log(JSON.stringify(result, null, 2));
    if (!result.ready) process.exitCode = 2;
    return;
  }
  console.log(JSON.stringify({
    id: SKILL_SPEC.id,
    slug: SKILL_SPEC.slug,
    title: SKILL_SPEC.title,
    category: SKILL_SPEC.category,
    inputs: SKILL_SPEC.inputsRequired.map((x) => x.field),
  }, null, 2));
}

if (process.argv[1] && process.argv[1].endsWith("skill_runner.ts")) {
  runCli();
}
