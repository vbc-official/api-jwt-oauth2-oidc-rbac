# Authentication and Authorization with OAuth2, OIDC, JWT, and RBAC (Xác thực và Phân quyền với OAuth2, OIDC, JWT và RBAC)

> **Category / Danh mục:** Backend & API Architecture | **Repository:** `vbc-official/api-jwt-oauth2-oidc-rbac` | **License:** MIT

- **EN:** Implements secure authentication and fine-grained authorization using OAuth2/OIDC flows, asymmetric JWT verification with JWKS rotation, refresh token rotation, and RBAC/ABAC policy enforcement.
- **VI:** **Xác thực và Phân quyền với OAuth2, OIDC, JWT và RBAC** - Triển khai xác thực bảo mật và phân quyền chi tiết bằng luồng OAuth2/OIDC, xác minh JWT bất đối xứng với xoay vòng JWKS, xoay vòng refresh token và thực thi chính sách RBAC/ABAC.

---

## 1. Overview & Core Capabilities / Tổng quan & Chức năng

This bilingual SEO skill equips AI agents and practitioners with a complete, repeatable execution workflow for **Authentication and Authorization with OAuth2, OIDC, JWT, and RBAC** (**Xác thực và Phân quyền với OAuth2, OIDC, JWT và RBAC**):
1. **Input Schema Enforcement / Kiểm tra đầu vào:** Validates 4 required input fields before execution begins.
2. **Structured 5-Step Workflow / Quy trình 5 bước chuẩn:** Guides execution from discovery and standards checks through final deliverable generation.
3. **Guardrails & Quality Gate / Kiểm soát chất lượng:** Enforces domain rules, highlights common failure modes, and provides a 4-item verification checklist.

## 2. When to Use & Sample Prompts / Khi nào sử dụng & Câu lệnh mẫu

- Securing multi-user APIs, SPAs, or mobile backends with external OIDC providers (Auth0, Cognito, Keycloak, Google) or first-party auth.
- Designing role-based and permission-based access control (RBAC) across organizations, teams, and resources.
- Auditing or hardening existing JWT/session handling against token theft, algorithm confusion, and privilege escalation.

**Sample Prompts (EN / VI):**
- *"Use `api-jwt-oauth2-oidc-rbac` to execute Authentication and Authorization with OAuth2, OIDC, JWT, and RBAC for my current project."*
- *"Áp dụng skill `api-jwt-oauth2-oidc-rbac` (Xác thực và Phân quyền với OAuth2, OIDC, JWT và RBAC) cho dự án hiện tại và xuất checklist nghiệm thu."*
- *"Generate the required input template and verification checklist for Authentication and Authorization with OAuth2, OIDC, JWT, and RBAC."*

## 3. Core Principles & Standards / Nguyên tắc & Tiêu chuẩn

- Separation of concerns: authentication verifies who the caller is (OIDC/JWT); authorization verifies what they can do on a specific resource (RBAC/ABAC).
- Short-lived access tokens + rotating refresh tokens: keep access JWTs short (5-15 minutes) and bind refresh tokens to revocation/reuse detection.
- Deny by default: every endpoint requires explicit auth middleware and permission checks unless explicitly marked public.

## 4. Required Inputs / Dữ liệu đầu vào

| Input Field | Requirement & Format |
| :--- | :--- |
| **Identity Provider** | OIDC issuer URL, JWKS endpoint, supported grant types (Authorization Code + PKCE, Client Credentials). |
| **Role & Permission Matrix** | Roles (owner, admin, member, viewer) mapped to granular action:resource permissions. |
| **Token Storage Model** | HttpOnly SameSite cookies for web BFF vs Bearer headers for mobile/M2M clients. |
| **Revocation Needs** | Whether immediate session/permission revocation is required before JWT expiry. |

**Sample JSON Payload (`input.json`):**
```json
{
  "Identity Provider": "<OIDC issuer URL, JWKS endpoint, supported grant >",
  "Role & Permission Matrix": "<Roles (owner, admin, member, viewer) mapped to g>",
  "Token Storage Model": "<HttpOnly SameSite cookies for web BFF vs Bearer >",
  "Revocation Needs": "<Whether immediate session/permission revocation >"
}
```

## 5. Step-by-Step Workflow / Quy trình thực hiện từng bước

### Step 1: Configure OAuth2/OIDC Flows Securely
  - Enforce Authorization Code Flow with PKCE (S256) for public/SPA/mobile clients; disable Implicit and ROPC grants.
  - Validate state and nonce parameters strictly to prevent CSRF and replay attacks.

### Step 2: Implement Strict JWT Verification
  - Verify signatures using asymmetric keys (RS256/ES256/EdDSA) fetched from the JWKS URI with kid-based caching and automatic key rotation.
  - Explicitly allowlist algorithms and validate iss, aud, exp, and nbf claims with bounded clock skew (<= 30 seconds).

### Step 3: Design RBAC Permission Middleware
  - Model permissions as action:resource strings (for example, invoices:write) rather than hardcoding role names in business handlers.
  - Combine role permissions with resource-ownership/tenant checks to prevent Horizontal Privilege Escalation (IDOR).

### Step 4: Implement Refresh Token Rotation & Revocation
  - Store hashed refresh tokens in the database with family_id and used_at; revoke the entire token family if a rotated token is reused.
  - Maintain a short-TTL Redis denylist for jti if immediate logout or role-demotion revocation is required.

### Step 5: Verify Security Boundaries with Negative Tests
  - Test alg=none, wrong audience, expired tokens, and tampered claims to ensure 401 Unauthorized.
  - Test cross-tenant resource IDs and insufficient role scopes to ensure 403 Forbidden.

## 6. Rules, Formulas & Guardrails / Quy tắc & Định mức kiểm soát

- Never accept alg: none or dynamically trust the token's alg header without an explicit server-side algorithm allowlist.
- Always verify both iss (issuer) and aud (audience) on every JWT; a valid token from another app must be rejected.
- Check resource ownership (resource.tenant_id === caller.tenant_id) on every single-item read/write, not just collection endpoints.

## 7. Common Pitfalls & Verification Checklist / Lỗi thường gặp & Checklist nghiệm thu

### Common Pitfalls to Avoid
- [!] Storing long-lived JWTs in localStorage for web apps, exposing them to any XSS vulnerability.
- [!] Checking role === 'admin' on the route without verifying the user belongs to the target organization/tenant.
- [!] Putting sensitive PII or mutable fine-grained permissions inside a 24-hour JWT that cannot be invalidated quickly.

### Verification Checklist
- [ ] JWT verification middleware with JWKS caching, algorithm allowlist, and strict iss/aud/exp validation.
- [ ] RBAC permission matrix and route-level authorization guards.
- [ ] Refresh token rotation store with reuse detection (if first-party auth).
- [ ] Automated security test suite covering 401, 403, and IDOR scenarios.

## 8. Installation & Repository Layout / Hướng dẫn Cài đặt & Cấu trúc Kho

### Quick Install / Cài đặt nhanh
```bash
git clone https://github.com/vbc-official/api-jwt-oauth2-oidc-rbac.git
```

- **Antigravity Plugin:** Copy this repository into `%USERPROFILE%\.gemini\config\plugins\api-jwt-oauth2-oidc-rbac` (Windows) or `~/.gemini/config/plugins/api-jwt-oauth2-oidc-rbac` (macOS/Linux).
- **Standalone Skill (Antigravity / Claude Code / Codex / Cursor / Gemini CLI):** Copy `skills/api-jwt-oauth2-oidc-rbac/` into `.agents/skills/api-jwt-oauth2-oidc-rbac` or `.claude/skills/api-jwt-oauth2-oidc-rbac`.

### Repository Layout / Cấu trúc tệp
```text
api-jwt-oauth2-oidc-rbac/
├── SKILL.md                              # Bilingual EN/VI agent instruction specification
├── skills/api-jwt-oauth2-oidc-rbac/SKILL.md         # Plugin-compatible skill path
├── plugin.json                           # Antigravity plugin manifest
├── README.md                             # Bilingual EN/VI user & SEO guide
└── assets/icon.svg
```

## License / Giấy phép

MIT License - Copyright (c) 2026 Vietnam Enterprise Community Development Co., Ltd. (VBC).
