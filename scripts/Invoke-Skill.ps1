<#
.SYNOPSIS
PowerShell runner for standalone skill repository api-jwt-oauth2-oidc-rbac.
#>
[CmdletBinding()]
param(
    [ValidateSet('Info', 'Checklist', 'Template', 'Validate', 'InstallLocal')]
    [string]$Mode = 'Info',
    [string]$Path = '',
    [string]$TargetDir = '.agents/skills/api-jwt-oauth2-oidc-rbac'
)

$ErrorActionPreference = 'Stop'
$SkillId = '031'
$SkillSlug = 'api-jwt-oauth2-oidc-rbac'
$RepoUrl = 'https://github.com/vbc-official/api-jwt-oauth2-oidc-rbac.git'

$RequiredInputs = @(
    @{ Field = 'Identity Provider'; Detail = 'OIDC issuer URL, JWKS endpoint, supported grant types (Authorization Code + PKCE, Client Credentials).' },
    @{ Field = 'Role & Permission Matrix'; Detail = 'Roles (owner, admin, member, viewer) mapped to granular action:resource permissions.' },
    @{ Field = 'Token Storage Model'; Detail = 'HttpOnly SameSite cookies for web BFF vs Bearer headers for mobile/M2M clients.' },
    @{ Field = 'Revocation Needs'; Detail = 'Whether immediate session/permission revocation is required before JWT expiry.' }
)
$Checklist = @(
    'JWT verification middleware with JWKS caching, algorithm allowlist, and strict iss/aud/exp validation.',
    'RBAC permission matrix and route-level authorization guards.',
    'Refresh token rotation store with reuse detection (if first-party auth).',
    'Automated security test suite covering 401, 403, and IDOR scenarios.'
)

switch ($Mode) {
    'Info' {
        [PSCustomObject]@{
            Id = $SkillId
            Slug = $SkillSlug
            Title = 'Authentication and Authorization with OAuth2, OIDC, JWT, and RBAC'
            Category = 'Backend & API Architecture'
            RequiredInputs = $RequiredInputs.Count
            ChecklistItems = $Checklist.Count
            CloneCommand = "git clone $RepoUrl $TargetDir"
        } | Format-List
    }
    'Checklist' {
        for ($i = 0; $i -lt $Checklist.Count; $i++) {
            Write-Output ("{0}. [ ] {1}" -f ($i + 1), $Checklist[$i])
        }
    }
    'Template' {
        $outPath = if ($Path) { $Path } else { "$SkillSlug-input.json" }
        $tpl = [ordered]@{}
        foreach ($item in $RequiredInputs) { $tpl[$item.Field] = '' }
        $tpl | ConvertTo-Json -Depth 4 | Set-Content -Path $outPath -Encoding UTF8
        Write-Output "Created template at $outPath"
    }
    'Validate' {
        if (-not $Path -or -not (Test-Path $Path)) { throw "Provide an existing JSON file via -Path." }
        $payload = Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json
        $missing = @()
        $present = @()
        foreach ($item in $RequiredInputs) {
            $f = $item.Field
            $val = $payload.$f
            if ($null -eq $val -or [string]::IsNullOrWhiteSpace([string]$val)) { $missing += $f } else { $present += $f }
        }
        [PSCustomObject]@{ Skill = $SkillSlug; Ready = ($missing.Count -eq 0); Present = $present; Missing = $missing } | ConvertTo-Json -Depth 4
        if ($missing.Count -gt 0) { exit 2 }
    }
    'InstallLocal' {
        git clone $RepoUrl $TargetDir
    }
}
