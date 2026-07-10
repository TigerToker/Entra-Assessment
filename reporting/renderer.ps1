<#
.SYNOPSIS
    Binds findings.json to /reporting/template.html and writes the final HTML report.

.DESCRIPTION
    The renderer is intentionally minimal and does not contain any inline HTML.
    All structure lives in template.html. The renderer evaluates a tiny Mustache-
    like syntax:

        {{variable}}                          -- escaped substitution
        {{{variable}}}                        -- raw substitution (no escaping)
        {{#if name}} ... {{/if}}              -- conditional block (truthy)
        {{#unless name}} ... {{/unless}}      -- inverse conditional block (falsy)
        {{#each items}} ... {{/each}}         -- repeat block (binds to each element)

    Dotted paths are supported within substitutions (e.g. {{counts.Critical}}).

.PARAMETER FindingsPath
    Path to findings.json produced by evaluator.ps1.

.PARAMETER TemplatePath
    Path to the HTML template.

.PARAMETER OutputPath
    Output HTML file path.

.PARAMETER SnapshotPath
    Optional path to tenant-data.json. When present, the report includes a
    Break-Glass Status panel sourced from breakGlassConfig / breakGlassAccounts.
    Defaults to tenant-data.json sitting beside FindingsPath.
#>
[CmdletBinding()]
param(
    [string]$FindingsPath = (Join-Path $PSScriptRoot '..\output\findings.json'),
    [string]$TemplatePath = (Join-Path $PSScriptRoot 'template.html'),
    [string]$OutputPath   = (Join-Path $PSScriptRoot '..\output\report.html'),
    [string]$SnapshotPath = (Join-Path (Split-Path -Parent (Join-Path $PSScriptRoot '..\output\findings.json')) 'tenant-data.json')
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$script:GeneratorVersion = '1.0.0'

#region View-model construction --------------------------------------------

function ConvertTo-Hashtable {
    param($obj)
    if ($null -eq $obj) { return $null }
    if ($obj -is [string]) { return $obj }
    if ($obj -is [System.Collections.IDictionary]) {
        $ht = @{}
        foreach ($k in $obj.Keys) { $ht[[string]$k] = ConvertTo-Hashtable $obj[$k] }
        return $ht
    }
    if ($obj -is [pscustomobject]) {
        $ht = @{}
        foreach ($p in $obj.PSObject.Properties) { $ht[$p.Name] = ConvertTo-Hashtable $p.Value }
        return $ht
    }
    if ($obj -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($e in $obj) { $list.Add((ConvertTo-Hashtable $e)) | Out-Null }
        return $list.ToArray()
    }
    return $obj
}

function Get-FindingViewModel {
    param([hashtable]$finding)
    $sev = [string]$finding.severity
    [ordered]@{
        ruleId            = [string]$finding.ruleId
        title             = [string]$finding.title
        description       = [string]$finding.description
        severity          = $sev
        severityLower     = $sev.ToLowerInvariant()
        category          = [string]$finding.category
        evidence          = [string]$finding.evidence
        recommendation    = [string]$finding.recommendation
        affectedCount     = @($finding.affectedResources).Count
        hasResources      = @($finding.affectedResources).Count -gt 0
        affectedResources = @(@($finding.affectedResources) | ForEach-Object {
            [ordered]@{
                id   = [string]$_.id
                name = [string]$_.name
            }
        })
    }
}

function New-BgFlag {
    param($value, [string]$okLabel, [string]$badLabel, [string]$unknownLabel = 'Unknown')
    if ($null -eq $value) { return @{ ok = $false; warn = $false; label = $unknownLabel } }
    if ($value -eq $true) { return @{ ok = $true;  warn = $false; label = $okLabel } }
    return @{ ok = $false; warn = $true; label = $badLabel }
}

function Build-BreakGlassViewModel {
    param($snapshot)

    $referenceUrl = 'https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access'

    if (-not $snapshot -or -not ($snapshot -is [System.Collections.IDictionary]) -or -not $snapshot.Contains('breakGlassConfig')) {
        return @{
            available     = $false
            status        = 'unknown'
            isDefined     = $false
            isSkipped     = $false
            isNotProvided = $false
            statusLabel   = 'Unknown'
            statusBadge   = 'info'
            skipReason    = ''
            referenceUrl  = $referenceUrl
            accountCount  = 0
            accounts      = @()
        }
    }

    $cfg      = [hashtable]$snapshot['breakGlassConfig']
    $accounts = @($snapshot['breakGlassAccounts'])
    $status   = [string]$cfg['status']

    $statusLabel = switch ($status) {
        'defined'     { 'Defined' }
        'skipped'     { 'Skipped' }
        'notProvided' { 'Not Provided' }
        default       { $status }
    }
    $statusBadge = switch ($status) {
        'defined'     { 'success' }
        'skipped'     { 'warn'    }
        'notProvided' { 'warn'    }
        default       { 'info'    }
    }

    $accountVms = foreach ($a in $accounts) {
        $a = [hashtable]$a
        $resolved      = [bool]$a['resolved']
        $upn           = if ($a['userPrincipalName']) { [string]$a['userPrincipalName'] } else { [string]$a['providedIdentifier'] }
        $display       = if ($a['displayName']) { [string]$a['displayName'] } else { $upn }
        $daysSince     = $a['daysSinceLastSignIn']

        $cloudOnlyFlag        = New-BgFlag $a['isCloudOnly']                'Cloud-only'           'Synced / federated'
        $phishResistantFlag   = New-BgFlag $a['hasPhishingResistantMethod'] 'Phishing-resistant'   'No FIDO2 / CBA / WHfB'
        $gaActiveFlag         = New-BgFlag $a['isGlobalAdminActive']        'Active Global Admin'  'Not active GA'
        $gaEligibleFlag       = if ([bool]$a['isGlobalAdminEligible']) {
            @{ ok = $false; warn = $true; label = 'PIM-eligible (should be permanent)' }
        } else {
            @{ ok = $true; warn = $false; label = 'Permanent active' }
        }
        $excludedMfaFlag = if ([int]$a['enforcedMfaCaPolicyCount'] -eq 0) {
            @{ ok = $true; warn = $false; label = 'No MFA CA policies enforced' }
        } elseif ([bool]$a['excludedFromAllMfaCa']) {
            @{ ok = $true; warn = $false; label = ('Excluded from all {0}' -f $a['enforcedMfaCaPolicyCount']) }
        } else {
            @{ ok = $false; warn = $true; label = ('Excluded from {0} of {1}' -f $a['excludedMfaCaPolicyCount'], $a['enforcedMfaCaPolicyCount']) }
        }
        $recentTestFlag = if ($null -eq $daysSince) {
            @{ ok = $false; warn = $true; label = 'No sign-in recorded' }
        } elseif ([int]$daysSince -le 90) {
            @{ ok = $true; warn = $false; label = ('Tested {0}d ago' -f $daysSince) }
        } else {
            @{ ok = $false; warn = $true; label = ('Last sign-in {0}d ago' -f $daysSince) }
        }

        $flags = @($cloudOnlyFlag, $phishResistantFlag, $gaActiveFlag, $gaEligibleFlag, $excludedMfaFlag, $recentTestFlag)
        $compliantCount = @($flags | Where-Object { $_.ok }).Count
        $overall = if (-not $resolved) { 'error' } elseif ($compliantCount -eq $flags.Count) { 'pass' } else { 'fail' }

        @{
            providedIdentifier = [string]$a['providedIdentifier']
            resolved           = $resolved
            unresolved         = (-not $resolved)
            resolutionError    = [string]$a['resolutionError']
            userPrincipalName  = $upn
            displayName        = $display
            domain             = [string]$a['domain']
            overallStatus      = $overall
            overallPass        = ($overall -eq 'pass')
            overallFail        = ($overall -eq 'fail')
            overallError       = ($overall -eq 'error')
            compliantCount     = $compliantCount
            totalCount         = $flags.Count
            cloudOnly          = $cloudOnlyFlag
            phishResistant     = $phishResistantFlag
            gaActive           = $gaActiveFlag
            gaEligible         = $gaEligibleFlag
            mfaExcluded        = $excludedMfaFlag
            recentTest         = $recentTestFlag
        }
    }

    @{
        available     = $true
        status        = $status
        statusLabel   = $statusLabel
        statusBadge   = $statusBadge
        isDefined     = ($status -eq 'defined')
        isSkipped     = ($status -eq 'skipped')
        isNotProvided = ($status -eq 'notProvided')
        skipReason    = [string]$cfg['skipReason']
        referenceUrl  = if ($cfg['referenceUrl']) { [string]$cfg['referenceUrl'] } else { $referenceUrl }
        accountCount  = @($accountVms).Count
        accounts      = @($accountVms)
        providedCount = [int]$cfg['providedCount']
        resolvedCount = [int]$cfg['resolvedCount']
    }
}

function Get-SnapshotPath {
    # Safe-traversal helper for nested snapshot hashtables. Returns $default
    # when any segment is missing or null; never throws.
    param($snapshot, [string]$path, $default = $null)
    if ($null -eq $snapshot) { return $default }
    $current = $snapshot
    foreach ($seg in ($path -split '\.')) {
        if ($null -eq $current) { return $default }
        if ($current -is [System.Collections.IDictionary]) {
            if ($current.Contains($seg)) { $current = $current[$seg] } else { return $default }
        }
        else { return $default }
    }
    if ($null -eq $current) { return $default }
    return $current
}

function Format-Count { param($n); if ($null -eq $n) { '—' } else { '{0:N0}' -f [int]$n } }

function New-Stat {
    # Helper to keep Build-HeroStats free of inline `if` expressions, which
    # PowerShell does not parse inside hashtable literals.
    param([string]$Label, $Value, [string]$Accent = 'info')
    @{ label = $Label; value = $Value; accent = $Accent }
}

function Get-PresenceAccent {
    # When the count is non-zero, surface it in the warning colour; when zero,
    # show it green so the stat reads as "good news".
    param([int]$Count, [string]$WarnAccent)
    if ($Count -gt 0) { $WarnAccent } else { 'pass' }
}

function Get-ThresholdAccent {
    param([double]$Value, [double]$Good, [double]$Warn)
    if ($Value -ge $Good) { return 'pass' }
    if ($Value -ge $Warn) { return 'medium' }
    return 'high'
}

function Build-PolicyStateBreakdown {
    param($snapshot)
    $policies = @(Get-SnapshotPath -snapshot $snapshot -path 'conditionalAccessPolicies' -default @())
    $total = $policies.Count
    if ($total -eq 0) { return $null }

    $enforced   = @($policies | Where-Object { $_['state'] -eq 'enabled' }).Count
    $reportOnly = @($policies | Where-Object { $_['state'] -eq 'enabledForReportingButNotEnforced' }).Count
    $disabled   = @($policies | Where-Object { $_['state'] -eq 'disabled' }).Count
    $other      = $total - $enforced - $reportOnly - $disabled

    $pct = { param($n) [math]::Round((($n / [double]$total) * 100), 1) }

    # Pre-built style="..." attribute strings so the template can emit them via
    # raw mustache ({{{ }}}) and avoid VS Code CSS-validator false positives
    # on {{...}} placeholders inside inline style attributes.
    $styleAttr = { param($pctValue, $color) ('style="width: {0}%; background: {1};"' -f $pctValue, $color) }

    $enforcedPct   = & $pct $enforced
    $reportOnlyPct = & $pct $reportOnly
    $disabledPct   = & $pct $disabled
    $otherPct      = & $pct $other

    @{
        total      = $total
        enforced   = @{ count = $enforced;   percent = $enforcedPct;   barStyle = (& $styleAttr $enforcedPct   'var(--pass)') }
        reportOnly = @{ count = $reportOnly; percent = $reportOnlyPct; barStyle = (& $styleAttr $reportOnlyPct 'var(--medium)') }
        disabled   = @{ count = $disabled;   percent = $disabledPct;   barStyle = (& $styleAttr $disabledPct   'var(--high)') }
        other      = @{ count = $other;      percent = $otherPct;      barStyle = (& $styleAttr $otherPct      'var(--info)') }
        reportOnlyHigh = ($total -gt 0 -and (($reportOnly / [double]$total) -ge 0.30))
    }
}

function Build-OverallPosture {
    param([hashtable]$counts)
    $crit = [int]$counts['Critical']
    $high = [int]$counts['High']
    $med  = [int]$counts['Medium']
    if ($crit -gt 0) {
        return @{
            level       = 'critical'
            label       = 'CRITICAL'
            badgeClass  = 'critical'
            headline    = 'Critical security gaps require immediate remediation.'
            message     = ("The tenant has {0} critical and {1} high-severity finding(s) that put identity, administration, or risk-response at active risk. Remediation should begin within 48 hours." -f $crit, $high)
        }
    }
    if ($high -gt 0) {
        return @{
            level       = 'high'
            label       = 'ELEVATED RISK'
            badgeClass  = 'high'
            headline    = 'Several high-severity gaps weaken the security posture.'
            message     = ("The tenant has {0} high-severity finding(s) plus {1} medium and should remediate the highs within two weeks." -f $high, $med)
        }
    }
    if ($med -gt 0) {
        return @{
            level       = 'medium'
            label       = 'ATTENTION REQUIRED'
            badgeClass  = 'medium'
            headline    = 'Posture is mostly aligned with best practice.'
            message     = ("The tenant has {0} medium-severity finding(s). Address as part of a 90-day hardening plan." -f $med)
        }
    }
    return @{
        level       = 'healthy'
        label       = 'HEALTHY'
        badgeClass  = 'pass'
        headline    = 'No critical, high, or medium findings detected.'
        message     = 'Continue to monitor and re-run this assessment quarterly to detect drift.'
    }
}

function Build-HeroStats {
    param([hashtable]$counts, $snapshot, $policyState)

    $totalUsers     = Get-SnapshotPath -snapshot $snapshot -path 'userRegistrationSummary.totalUsers'
    $mfaRegPct      = Get-SnapshotPath -snapshot $snapshot -path 'userRegistrationSummary.mfaRegisteredPercent'
    $passkeyPct     = Get-SnapshotPath -snapshot $snapshot -path 'userRegistrationSummary.passkeyRegisteredPercent'
    $atRisk         = Get-SnapshotPath -snapshot $snapshot -path 'riskyUserSummary.atRiskCount'
    $compromised    = Get-SnapshotPath -snapshot $snapshot -path 'riskyUserSummary.confirmedCompromised'
    $admins         = @(Get-SnapshotPath -snapshot $snapshot -path 'directoryRoleAssignments' -default @()).Count
    $pimEligible    = @(Get-SnapshotPath -snapshot $snapshot -path 'pimEligibleAssignments' -default @()).Count
    $apps           = @(Get-SnapshotPath -snapshot $snapshot -path 'applications' -default @()).Count

    $stats = New-Object System.Collections.Generic.List[object]

    $stats.Add((New-Stat 'Critical Findings' (Format-Count $counts['Critical']) (Get-PresenceAccent ([int]$counts['Critical']) 'critical'))) | Out-Null
    $stats.Add((New-Stat 'High Findings'     (Format-Count $counts['High'])     (Get-PresenceAccent ([int]$counts['High'])     'high')))     | Out-Null
    $stats.Add((New-Stat 'Medium Findings'   (Format-Count $counts['Medium'])   (Get-PresenceAccent ([int]$counts['Medium'])   'medium')))   | Out-Null
    $stats.Add((New-Stat 'Low Findings'      (Format-Count $counts['Low'])      'low')) | Out-Null

    if ($policyState) {
        $reportOnlyAccent = if ($policyState.reportOnlyHigh) { 'medium' } else { 'info' }
        $disabledAccent   = Get-PresenceAccent ([int]$policyState.disabled.count) 'high'
        $stats.Add((New-Stat 'Total CA Policies' (Format-Count $policyState.total)            'info'))            | Out-Null
        $stats.Add((New-Stat 'Enforced (On)'     (Format-Count $policyState.enforced.count)   'pass'))            | Out-Null
        $stats.Add((New-Stat 'Report-Only'       (Format-Count $policyState.reportOnly.count) $reportOnlyAccent)) | Out-Null
        $stats.Add((New-Stat 'Disabled'          (Format-Count $policyState.disabled.count)   $disabledAccent))   | Out-Null
    }

    if ($null -ne $totalUsers)  { $stats.Add((New-Stat 'Total Users' (Format-Count $totalUsers) 'info')) | Out-Null }
    if ($null -ne $mfaRegPct)   {
        $stats.Add((New-Stat 'MFA Registered' ('{0}%' -f [math]::Round([double]$mfaRegPct, 1)) (Get-ThresholdAccent ([double]$mfaRegPct) 90 70))) | Out-Null
    }
    if ($null -ne $passkeyPct)  {
        # Passkey adoption < 10% is still considered failing per USR-005; tiny
        # positive percentages reflect early rollout, so map them to amber.
        $passkeyAccent = if ([double]$passkeyPct -ge 10) { 'pass' } elseif ([double]$passkeyPct -gt 0) { 'medium' } else { 'high' }
        $stats.Add((New-Stat 'Passkey Registered' ('{0}%' -f [math]::Round([double]$passkeyPct, 1)) $passkeyAccent)) | Out-Null
    }
    if ($null -ne $atRisk)      { $stats.Add((New-Stat 'Users At Risk'         (Format-Count $atRisk)      (Get-PresenceAccent ([int]$atRisk)      'high')))     | Out-Null }
    if ($null -ne $compromised) { $stats.Add((New-Stat 'Confirmed Compromised' (Format-Count $compromised) (Get-PresenceAccent ([int]$compromised) 'critical'))) | Out-Null }
    if ($admins      -gt 0)     { $stats.Add((New-Stat 'Privileged Role Assignments' (Format-Count $admins)      'info')) | Out-Null }
    if ($pimEligible -gt 0)     { $stats.Add((New-Stat 'PIM-Eligible Assignments'    (Format-Count $pimEligible) 'info')) | Out-Null }
    if ($apps        -gt 0)     { $stats.Add((New-Stat 'Applications'                (Format-Count $apps)        'info')) | Out-Null }

    return $stats.ToArray()
}

# Static mapping rule -> Zero Trust pillar. Keep it inline so future rule
# additions remain self-documenting at the renderer layer; default to
# 'verify' for any new auth/CA rule, 'leastpriv' for any new ADMIN/APP/WI
# rule, 'breach' for new IDP/USR rule.
$script:ZtPillarOverrides = @{
    'CA-004'   = 'breach';    'CA-005' = 'breach';    'CA-008' = 'breach'
    'CA-010'   = 'breach';    'CA-013' = 'breach';    'CA-014' = 'breach'
    'CA-020'   = 'breach';    'CA-021' = 'breach';    'CA-024' = 'breach'
    'CA-022'   = 'leastpriv'; 'CA-023' = 'leastpriv'; 'CA-012' = 'leastpriv'
    'ADMIN-007'= 'breach';    'ADMIN-009'= 'breach';  'ADMIN-010'= 'breach'
    'ADMIN-011'= 'breach';    'ADMIN-012'= 'breach';  'ADMIN-013'= 'breach'
    'ADMIN-014'= 'breach';    'ADMIN-015'= 'breach';  'ADMIN-016'= 'breach'
    'ADMIN-017'= 'breach';    'ADMIN-020'= 'breach'
    'USR-001'  = 'breach';    'USR-002' = 'breach';   'USR-003' = 'breach'
    'USR-006'  = 'breach'
}

function Get-ZtPillarKey {
    param([string]$ruleId, [string]$category)
    if ($script:ZtPillarOverrides.ContainsKey($ruleId)) { return $script:ZtPillarOverrides[$ruleId] }
    switch ($category) {
        'IdentityProtection' { return 'breach' }
        'Users'              { return 'breach' }
        'AdminRoles'         { return 'leastpriv' }
        'Applications'       { return 'leastpriv' }
        'WorkloadIdentity'   { return 'leastpriv' }
        'Authentication'     { return 'verify' }
        'ConditionalAccess'  { return 'verify' }
        default              { return 'verify' }
    }
}

function Build-ZeroTrustPillars {
    param([array]$ruleResults, [array]$findings)

    $pillarDefs = @(
        @{ key = 'verify';    name = 'Verify Explicitly'; tagline = 'Authenticate every request with strong, phishing-resistant signals.' }
        @{ key = 'leastpriv'; name = 'Least Privilege';   tagline = 'Limit standing privilege and the blast radius of any single identity.' }
        @{ key = 'breach';    name = 'Assume Breach';     tagline = 'Detect compromise, respond automatically, and maintain emergency access.' }
    )

    $pillars = foreach ($p in $pillarDefs) {
        $key       = $p.key
        $pillarRr  = @($ruleResults | Where-Object { (Get-ZtPillarKey -ruleId $_.ruleId -category $_.category) -eq $key })
        $passCount    = @($pillarRr | Where-Object { $_.status -eq 'Pass' }).Count
        $failCount    = @($pillarRr | Where-Object { $_.status -eq 'Fail' }).Count
        $skippedCount = @($pillarRr | Where-Object { $_.status -eq 'Skipped' }).Count
        # Score only against rules that were actually evaluated; skipped rules
        # neither help nor hurt the pillar score.
        $scoredTotal  = $passCount + $failCount
        $total        = $pillarRr.Count
        $score        = if ($scoredTotal -gt 0) { [int][math]::Round((($passCount / [double]$scoredTotal) * 100), 0) } else { 0 }

        if     ($score -ge 80) { $status = 'Strong';  $statusClass = 'pass';   $statusIcon = '●' }
        elseif ($score -ge 50) { $status = 'Partial'; $statusClass = 'medium'; $statusIcon = '◐' }
        else                   { $status = 'Weak';    $statusClass = 'high';   $statusIcon = '○' }

        $barColor = switch ($statusClass) {
            'pass'   { 'var(--pass)' }
            'medium' { 'var(--medium)' }
            'high'   { 'var(--high)' }
            default  { 'var(--info)' }
        }

        $topFails = @($findings |
            Where-Object { (Get-ZtPillarKey -ruleId $_.ruleId -category $_.category) -eq $key -and $_.severity -in @('Critical','High') } |
            Select-Object -First 3 |
            ForEach-Object { @{ title = $_.title; severityLower = $_.severityLower } })

        # Pre-built style="..." attribute, emitted via {{{barStyle}}} in the
        # template (see Build-PolicyStateBreakdown for the same pattern).
        $barStyle = 'style="width: {0}%; background: {1};"' -f $score, $barColor

        @{
            key          = $key
            name         = $p.name
            tagline      = $p.tagline
            passCount    = $passCount
            failCount    = $failCount
            skippedCount = $skippedCount
            hasSkipped   = ($skippedCount -gt 0)
            scoredTotal  = $scoredTotal
            totalCount   = $total
            scorePercent = $score
            scoreLabel   = ('{0}%' -f $score)
            status       = $status
            statusClass  = $statusClass
            statusIcon   = $statusIcon
            barColor     = $barColor
            barStyle     = $barStyle
            topFails     = $topFails
            hasTopFails  = ($topFails.Count -gt 0)
            allClean     = ($failCount -eq 0 -and $scoredTotal -gt 0)
        }
    }
    return ,@($pillars)
}

function Build-StrengthsAndWeaknesses {
    param([array]$ruleResults, [array]$findings)

    $sevWeight = @{ Critical = 0; High = 1; Medium = 2; Low = 3; Info = 4 }

    # Strengths: Critical/High passing rules, then a top-up of Medium passes if
    # the headline list is sparse. Material-only — never includes Low/Info.
    $primaryStrengths = @($ruleResults |
        Where-Object { $_.status -eq 'Pass' -and $_.severity -in @('Critical','High') } |
        Sort-Object @{ Expression = { $sevWeight[[string]$_.severity] } }, ruleId)

    $secondaryStrengths = @($ruleResults |
        Where-Object { $_.status -eq 'Pass' -and $_.severity -eq 'Medium' } |
        Sort-Object ruleId)

    $strengths = @($primaryStrengths)
    if ($strengths.Count -lt 6) {
        $strengths = @(@($strengths + $secondaryStrengths) | Select-Object -First 12)
    } else {
        $strengths = @($strengths | Select-Object -First 12)
    }

    $strengthVms = @($strengths | ForEach-Object {
        # Rule titles are phrased as risk statements (e.g. "Block legacy
        # authentication"). For a passing rule that reads naturally as
        # "Risk averted: <title>". We keep the raw title so users can still
        # map back to the detailed rule entry.
        @{
            ruleId        = [string]$_.ruleId
            title         = [string]$_.title
            severity      = [string]$_.severity
            severityLower = [string]$_.severityLower
            icon          = '✓'
            prefix        = 'Risk averted'
        }
    })

    # Weaknesses: Critical -> High -> Medium failing findings, capped at 12.
    $weaknesses = @($findings |
        Where-Object { $_.severity -in @('Critical','High','Medium') } |
        Sort-Object @{ Expression = { $sevWeight[[string]$_.severity] } }, ruleId |
        Select-Object -First 12)

    $weaknessVms = @($weaknesses | ForEach-Object {
        $icon = switch ($_.severity) {
            'Critical' { '●' }
            'High'     { '●' }
            'Medium'   { '●' }
            default    { '•' }
        }
        @{
            ruleId        = [string]$_.ruleId
            title         = [string]$_.title
            severity      = [string]$_.severity
            severityLower = [string]$_.severityLower
            description   = [string]$_.description
            icon          = $icon
        }
    })

    return @{
        strengths      = $strengthVms
        weaknesses     = $weaknessVms
        hasStrengths   = ($strengthVms.Count -gt 0)
        hasWeaknesses  = ($weaknessVms.Count -gt 0)
    }
}

function Build-ViewModel {
    param([hashtable]$findingsDoc, $snapshot)

    $summary  = [hashtable]$findingsDoc.summary
    $findings = @($findingsDoc.findings | ForEach-Object { Get-FindingViewModel ([hashtable]$_) })

    $byCategory = @{
        ConditionalAccess  = New-Object System.Collections.Generic.List[object]
        IdentityProtection = New-Object System.Collections.Generic.List[object]
        Authentication     = New-Object System.Collections.Generic.List[object]
        WorkloadIdentity   = New-Object System.Collections.Generic.List[object]
        AdminRoles         = New-Object System.Collections.Generic.List[object]
        Users              = New-Object System.Collections.Generic.List[object]
        Applications       = New-Object System.Collections.Generic.List[object]
    }
    foreach ($f in $findings) {
        if ($byCategory.ContainsKey($f.category)) {
            $byCategory[$f.category].Add($f) | Out-Null
        }
    }

    $top = @($findings |
        Where-Object { $_.severity -in @('Critical','High') } |
        Select-Object -First 5)

    $recs = @($findings | Select-Object -Property `
        @{n='severity';      e={ $_.severity }},
        @{n='severityLower'; e={ $_.severityLower }},
        @{n='ruleId';        e={ $_.ruleId }},
        @{n='title';         e={ $_.title }},
        @{n='recommendation';e={ $_.recommendation }})

    $ruleResults = @($summary.ruleResults | ForEach-Object {
        $sev = [string]$_.severity
        $st  = [string]$_.status
        # ruleSummaries entries only carry skipReason when status='Skipped';
        # tolerate its absence on Pass/Fail rows.
        $skipReason = ''
        if ($_ -is [System.Collections.IDictionary] -and $_.Contains('skipReason')) {
            $skipReason = [string]$_['skipReason']
        }
        elseif ($_.PSObject.Properties['skipReason']) {
            $skipReason = [string]$_.skipReason
        }
        [ordered]@{
            ruleId        = [string]$_.ruleId
            title         = [string]$_.title
            category      = [string]$_.category
            severity      = $sev
            severityLower = $sev.ToLowerInvariant()
            status        = $st
            statusLower   = $st.ToLowerInvariant()
            affectedCount = [int]$_.affectedCount
            isSkipped     = ($st -eq 'Skipped')
            skipReason    = $skipReason
        }
    })

    $counts        = [hashtable]$summary.bySeverity
    $policyState   = Build-PolicyStateBreakdown -snapshot $snapshot
    $overall       = Build-OverallPosture       -counts   $counts
    $execStats     = Build-HeroStats            -counts   $counts -snapshot $snapshot -policyState $policyState
    $ztPillars     = Build-ZeroTrustPillars     -ruleResults $ruleResults -findings $findings
    $sw            = Build-StrengthsAndWeaknesses -ruleResults $ruleResults -findings $findings

    return @{
        tenantId          = [string]$summary.tenantId
        tenantDisplayName = if ($summary.tenantDisplayName) { [string]$summary.tenantDisplayName } else { '' }
        generatedAt       = [string]$summary.generatedAt
        rulesEvaluated    = [int]$summary.rulesEvaluated
        findingsCount     = [int]$summary.findingsCount
        counts            = $counts
        topFindings       = $top
        overall           = $overall
        executiveStats    = $execStats
        hasPolicyState    = ($null -ne $policyState)
        policyState       = $policyState
        ztPillars         = $ztPillars
        keyStrengths      = $sw.strengths
        keyWeaknesses     = $sw.weaknesses
        hasKeyStrengths   = $sw.hasStrengths
        hasKeyWeaknesses  = $sw.hasWeaknesses
        caFindings        = $byCategory.ConditionalAccess.ToArray()
        idpFindings       = $byCategory.IdentityProtection.ToArray()
        authFindings      = $byCategory.Authentication.ToArray()
        wiFindings        = $byCategory.WorkloadIdentity.ToArray()
        adminFindings     = $byCategory.AdminRoles.ToArray()
        userFindings      = $byCategory.Users.ToArray()
        appFindings       = $byCategory.Applications.ToArray()
        # Per-category counts surfaced for tab-nav badges.
        caFindingsCount    = [int]$byCategory.ConditionalAccess.Count
        idpFindingsCount   = [int]$byCategory.IdentityProtection.Count
        authFindingsCount  = [int]$byCategory.Authentication.Count
        wiFindingsCount    = [int]$byCategory.WorkloadIdentity.Count
        adminFindingsCount = [int]$byCategory.AdminRoles.Count
        userFindingsCount  = [int]$byCategory.Users.Count
        appFindingsCount   = [int]$byCategory.Applications.Count
        recommendationsCount = [int]$recs.Count
        ruleResultsCount     = [int]$ruleResults.Count
        recommendations   = $recs
        ruleResults       = $ruleResults
        breakGlass        = (Build-BreakGlassViewModel -snapshot $snapshot)
        generatorVersion  = $script:GeneratorVersion
    }
}

#endregion

#region Mustache-lite engine -----------------------------------------------

function Get-VmValue {
    param($context, [string]$path)
    if ([string]::IsNullOrEmpty($path) -or $path -eq '.') { return $context }
    $current = $context
    foreach ($seg in ($path -split '\.')) {
        if ($null -eq $current) { return $null }
        if ($current -is [System.Collections.IDictionary]) {
            if ($current.Contains($seg)) { $current = $current[$seg] } else { return $null }
        }
        elseif ($current -is [pscustomobject]) {
            $p = $current.PSObject.Properties[$seg]
            if ($p) { $current = $p.Value } else { return $null }
        }
        else { return $null }
    }
    return $current
}

function Test-Truthy {
    param($value)
    if ($null -eq $value) { return $false }
    if ($value -is [bool]) { return $value }
    if ($value -is [string]) { return $value.Length -gt 0 }
    if ($value -is [System.Collections.IEnumerable]) { return @($value).Count -gt 0 }
    if ($value -is [int] -or $value -is [long] -or $value -is [double]) { return $value -ne 0 }
    return $true
}

function ConvertTo-HtmlEscaped {
    param([string]$s)
    if ($null -eq $s) { return '' }
    return $s.Replace('&','&amp;').Replace('<','&lt;').Replace('>','&gt;').Replace('"','&quot;').Replace("'", '&#39;')
}

function Invoke-Template {
    <#
        Render a template string in the given context (hashtable / pscustomobject).
        Handles nested blocks via a recursive single-pass parser.
    #>
    param(
        [Parameter(Mandatory)][string]$Template,
        [Parameter(Mandatory)]$Context
    )

    $i = 0
    $len = $Template.Length
    $sb = New-Object System.Text.StringBuilder

    while ($i -lt $len) {
        $open = $Template.IndexOf('{{', $i)
        if ($open -lt 0) {
            [void]$sb.Append($Template.Substring($i))
            break
        }
        [void]$sb.Append($Template.Substring($i, $open - $i))
        $close = $Template.IndexOf('}}', $open + 2)
        if ($close -lt 0) {
            [void]$sb.Append($Template.Substring($open))
            break
        }
        $tagBody = $Template.Substring($open + 2, $close - ($open + 2)).Trim()
        $i = $close + 2

        # Triple-mustache: {{{var}}}
        if ($tagBody.StartsWith('{') -and $Template.Length -gt $close + 2 -and $Template[$close + 2] -eq '}') {
            $name = $tagBody.TrimStart('{').Trim()
            $i = $close + 3
            $val = Get-VmValue -context $Context -path $name
            if ($null -ne $val) { [void]$sb.Append([string]$val) }
            continue
        }

        if ($tagBody.StartsWith('#each ')) {
            $name = $tagBody.Substring(6).Trim()
            $closeTag = "{{/each}}"
            $blockBody = Get-BlockBody -Template $Template -StartIndex $i -OpenTag "{{#each $name}}" -OtherOpenTagPattern '\{\{#each ' -CloseTag $closeTag -OpenAlternate "{{#each "
            $i = $blockBody.NextIndex
            $list = @(Get-VmValue -context $Context -path $name)
            foreach ($el in $list) {
                $childCtx = if ($el -is [System.Collections.IDictionary] -or $el -is [pscustomobject]) { $el } else { @{ '.' = $el } }
                [void]$sb.Append((Invoke-Template -Template $blockBody.Body -Context $childCtx))
            }
            continue
        }

        if ($tagBody.StartsWith('#if ')) {
            $name = $tagBody.Substring(4).Trim()
            $closeTag = "{{/if}}"
            $blockBody = Get-BlockBody -Template $Template -StartIndex $i -OpenTag "{{#if $name}}" -OtherOpenTagPattern '\{\{#if ' -CloseTag $closeTag -OpenAlternate "{{#if "
            $i = $blockBody.NextIndex
            $val = Get-VmValue -context $Context -path $name
            if (Test-Truthy $val) {
                [void]$sb.Append((Invoke-Template -Template $blockBody.Body -Context $Context))
            }
            continue
        }

        if ($tagBody.StartsWith('#unless ')) {
            $name = $tagBody.Substring(8).Trim()
            $closeTag = "{{/unless}}"
            $blockBody = Get-BlockBody -Template $Template -StartIndex $i -OpenTag "{{#unless $name}}" -OtherOpenTagPattern '\{\{#unless ' -CloseTag $closeTag -OpenAlternate "{{#unless "
            $i = $blockBody.NextIndex
            $val = Get-VmValue -context $Context -path $name
            if (-not (Test-Truthy $val)) {
                [void]$sb.Append((Invoke-Template -Template $blockBody.Body -Context $Context))
            }
            continue
        }

        # Plain {{variable}} - HTML escaped
        $val = Get-VmValue -context $Context -path $tagBody
        if ($null -ne $val) {
            if ($val -is [System.Collections.IEnumerable] -and -not ($val -is [string])) {
                [void]$sb.Append((ConvertTo-HtmlEscaped (($val | ForEach-Object { [string]$_ }) -join ', ')))
            } else {
                [void]$sb.Append((ConvertTo-HtmlEscaped ([string]$val)))
            }
        }
    }

    return $sb.ToString()
}

function Get-BlockBody {
    <#
        Find the matching close tag for a block, accounting for nested same-kind opens.
    #>
    param(
        [string]$Template,
        [int]$StartIndex,
        [string]$OpenTag,            # not used for matching directly, but kept for clarity
        [string]$OtherOpenTagPattern, # regex pattern of the opening form, e.g. \{\{#if 
        [string]$CloseTag,
        [string]$OpenAlternate       # literal prefix used to count nested opens
    )

    $depth = 1
    $cursor = $StartIndex
    while ($depth -gt 0 -and $cursor -lt $Template.Length) {
        $nextOpen  = $Template.IndexOf($OpenAlternate, $cursor)
        $nextClose = $Template.IndexOf($CloseTag, $cursor)
        if ($nextClose -lt 0) { throw "Missing $CloseTag in template." }
        if ($nextOpen -ge 0 -and $nextOpen -lt $nextClose) {
            $depth++
            $cursor = $nextOpen + $OpenAlternate.Length
        } else {
            $depth--
            if ($depth -eq 0) {
                $body = $Template.Substring($StartIndex, $nextClose - $StartIndex)
                return [pscustomobject]@{
                    Body      = $body
                    NextIndex = $nextClose + $CloseTag.Length
                }
            }
            $cursor = $nextClose + $CloseTag.Length
        }
    }
    throw "Unbalanced template block; expected $CloseTag."
}

#endregion

#region Main ----------------------------------------------------------------

if (-not (Test-Path -LiteralPath $FindingsPath)) { throw "Findings file not found: $FindingsPath" }
if (-not (Test-Path -LiteralPath $TemplatePath)) { throw "Template not found: $TemplatePath" }

Write-Host "Loading findings : $FindingsPath" -ForegroundColor Cyan
$findingsDoc = ConvertTo-Hashtable (ConvertFrom-Json (Get-Content -LiteralPath $FindingsPath -Raw -Encoding UTF8))

$snapshot = $null
if ($SnapshotPath -and (Test-Path -LiteralPath $SnapshotPath)) {
    Write-Host "Loading snapshot : $SnapshotPath" -ForegroundColor Cyan
    $snapshot = ConvertTo-Hashtable (ConvertFrom-Json (Get-Content -LiteralPath $SnapshotPath -Raw -Encoding UTF8))
} else {
    Write-Host "Snapshot not found (skipping break-glass section): $SnapshotPath" -ForegroundColor Yellow
}

Write-Host "Building view-model" -ForegroundColor Cyan
$vm = Build-ViewModel -findingsDoc $findingsDoc -snapshot $snapshot

Write-Host "Loading template : $TemplatePath" -ForegroundColor Cyan
$template = Get-Content -LiteralPath $TemplatePath -Raw -Encoding UTF8

Write-Host "Rendering report" -ForegroundColor Cyan
$html = Invoke-Template -Template $template -Context $vm

$outDir = Split-Path -Parent $OutputPath
if (-not (Test-Path -LiteralPath $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}
Set-Content -LiteralPath $OutputPath -Value $html -Encoding UTF8

Write-Host ''
Write-Host "Report written to: $OutputPath" -ForegroundColor Green

#endregion
