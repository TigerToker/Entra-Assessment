<#
.SYNOPSIS
    End-to-end orchestrator: collect tenant data, evaluate against the baseline,
    and render the HTML report.

.PARAMETER OutputDirectory
    Folder for the artifacts. Defaults to ./output.

.PARAMETER TenantId
    Optional tenant id passed through to the collector.

.PARAMETER UseDeviceCode
    Passed through to the collector.

.PARAMETER SkipCollect
    Skip the collector step (re-use an existing tenant-data.json).

.PARAMETER SnapshotPath
    Path to a tenant-data.json supplied by a customer (or any externally produced
    snapshot). When set, the collector is skipped and the snapshot is copied into
    the output directory before evaluation / rendering.

.PARAMETER UseSampleData
    Use the bundled synthetic tenant snapshot from /samples instead of connecting
    to Microsoft Graph. Useful for offline demos and CI tests.

.PARAMETER BreakGlassAccounts
    One or more break-glass / emergency-access account identifiers (UPN or objectId).
    When provided, the collector performs deep per-account validation against the
    Microsoft Entra emergency access best-practice checklist
    (https://learn.microsoft.com/entra/identity/role-based-access-control/security-emergency-access).

.PARAMETER SkipBreakGlassValidation
    Explicitly skip break-glass validation. The report will display a 'Skipped' banner
    that points the reader at the Microsoft best-practice guidance. Without this switch
    AND without -BreakGlassAccounts, the report will display a 'Not provided' banner.
#>
[CmdletBinding()]
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'output'),
    [string]$TenantId,
    [switch]$UseDeviceCode,
    [switch]$SkipCollect,
    [string]$SnapshotPath,
    [switch]$UseSampleData,
    [string[]]$BreakGlassAccounts,
    [switch]$SkipBreakGlassValidation
)

$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $OutputDirectory)) {
    New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
}
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path

$tenantDataPath = Join-Path $OutputDirectory 'tenant-data.json'
$findingsPath   = Join-Path $OutputDirectory 'findings.json'
$reportPath     = Join-Path $OutputDirectory 'report.html'

if ($UseSampleData) {
    Write-Host '== Using bundled sample data ==' -ForegroundColor Cyan
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'samples\sample-tenant-data.json') -Destination $tenantDataPath -Force
}
elseif ($SnapshotPath) {
    Write-Host "== Using supplied snapshot: $SnapshotPath ==" -ForegroundColor Cyan
    if (-not (Test-Path -LiteralPath $SnapshotPath)) {
        throw "Snapshot file '$SnapshotPath' does not exist."
    }
    $resolvedSnapshot = (Resolve-Path -LiteralPath $SnapshotPath).Path
    if ($resolvedSnapshot -ne $tenantDataPath) {
        Copy-Item -LiteralPath $resolvedSnapshot -Destination $tenantDataPath -Force
    }
    if ($BreakGlassAccounts -or $SkipBreakGlassValidation) {
        Write-Warning 'Break-glass parameters are ignored when -SnapshotPath is used; the snapshot already contains breakGlassConfig.'
    }
}
elseif (-not $SkipCollect) {
    Write-Host '== Step 1/3 : Collecting tenant data ==' -ForegroundColor Cyan
    if ($BreakGlassAccounts -and $SkipBreakGlassValidation) {
        throw 'Use either -BreakGlassAccounts or -SkipBreakGlassValidation, not both.'
    }
    $collectArgs = @{ OutputPath = $OutputDirectory }
    if ($TenantId)                  { $collectArgs['TenantId']                  = $TenantId }
    if ($UseDeviceCode)             { $collectArgs['UseDeviceCode']             = $true }
    if ($BreakGlassAccounts)        { $collectArgs['BreakGlassAccounts']        = $BreakGlassAccounts }
    if ($SkipBreakGlassValidation)  { $collectArgs['SkipBreakGlassValidation']  = $true }
    & (Join-Path $PSScriptRoot 'collector\Collect-TenantData.ps1') @collectArgs
}
else {
    Write-Host '== Skipping collection (using existing tenant-data.json) ==' -ForegroundColor Yellow
    if (-not (Test-Path -LiteralPath $tenantDataPath)) {
        throw "Snapshot $tenantDataPath does not exist; cannot SkipCollect."
    }
}

Write-Host ''
Write-Host '== Step 2/3 : Evaluating against baseline ==' -ForegroundColor Cyan
& (Join-Path $PSScriptRoot 'engine\evaluator.ps1') `
    -DataPath       $tenantDataPath `
    -RulesDirectory (Join-Path $PSScriptRoot 'baseline\rules') `
    -OutputPath     $findingsPath

Write-Host ''
Write-Host '== Step 3/3 : Rendering HTML report ==' -ForegroundColor Cyan
& (Join-Path $PSScriptRoot 'reporting\renderer.ps1') `
    -FindingsPath  $findingsPath `
    -TemplatePath  (Join-Path $PSScriptRoot 'reporting\template.html') `
    -OutputPath    $reportPath `
    -SnapshotPath  $tenantDataPath

Write-Host ''
Write-Host '== Done ==' -ForegroundColor Green
Write-Host "Snapshot : $tenantDataPath"
Write-Host "Findings : $findingsPath"
Write-Host "Report   : $reportPath"
