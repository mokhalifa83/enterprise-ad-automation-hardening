<#
.SYNOPSIS
    Generates an executive-ready Active Directory Security Audit HTML report.

.DESCRIPTION
    Performs read-only security posture checks across Active Directory:
    - Inactive user accounts (no logon for X days)
    - Enabled accounts with PasswordNeverExpires set
    - Privileged group membership (Domain Admins & Enterprise Admins)
    - Stale computer objects
    Outputs a clean, self-contained HTML report for IT management & compliance.

.PARAMETER InactiveDays
    Threshold in days to flag inactive users and stale computers (default: 90).

.PARAMETER OutputPath
    Directory where the HTML audit report will be saved (default: ..\reports).

.EXAMPLE
    .\04-Get-ADSecurityAudit.ps1
    .\04-Get-ADSecurityAudit.ps1 -InactiveDays 60 -OutputPath "C:\Audits"
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $false)]
    [int]$InactiveDays = 90,

    [Parameter(Mandatory = $false)]
    [string]$OutputPath = "..\reports"
)

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "ActiveDirectory PowerShell module is required. Run on a Domain Controller or install RSAT."
    exit 1
}

Import-Module ActiveDirectory -ErrorAction Stop

if (-not (Test-Path -Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

$Domain = Get-ADDomain
$CutoffDate = (Get-Date).AddDays(-$InactiveDays)
$ReportDate = Get-Date -Format "yyyy-MM-dd HH:mm"
$FileStamp = Get-Date -Format "yyyyMMdd-HHmm"
$ReportFile = Join-Path -Path $OutputPath -ChildPath "AD-Security-Audit-$FileStamp.html"

Write-Host "[INFO] Running Active Directory security audit on '$($Domain.DNSRoot)'..." -ForegroundColor Cyan

# 1. Inactive Enabled Users
$InactiveUsers = Get-ADUser -Filter { Enabled -eq $true } -Properties LastLogonDate, Department, Title |
    Where-Object { ($null -eq $_.LastLogonDate) -or ($_.LastLogonDate -lt $CutoffDate) } |
    Select-Object SamAccountName, Name, Department, Title, LastLogonDate

# 2. Password Never Expires (Enabled Users)
$PasswordNeverExpires = Get-ADUser -Filter { Enabled -eq $true -and PasswordNeverExpires -eq $true } -Properties Department, PasswordLastSet |
    Select-Object SamAccountName, Name, Department, PasswordLastSet

# 3. Privileged Accounts (Domain Admins & Enterprise Admins)
$PrivilegedGroups = @("Domain Admins", "Enterprise Admins")
$PrivilegedMembers = foreach ($GroupName in $PrivilegedGroups) {
    $Group = Get-ADGroup -Identity $GroupName -ErrorAction SilentlyContinue
    if ($Group) {
        Get-ADGroupMember -Identity $GroupName -Recursive | ForEach-Object {
            [PSCustomObject]@{
                GroupName      = $GroupName
                SamAccountName = $_.SamAccountName
                Name           = $_.Name
                ObjectClass    = $_.objectClass
            }
        }
    }
}

# 4. Stale Computer Accounts
$StaleComputers = Get-ADComputer -Filter { Enabled -eq $true } -Properties LastLogonDate, OperatingSystem |
    Where-Object { ($null -eq $_.LastLogonDate) -or ($_.LastLogonDate -lt $CutoffDate) } |
    Select-Object Name, OperatingSystem, LastLogonDate

# Helper to convert objects to clean HTML table rows
function ConvertTo-TableRows {
    param ([array]$Data, [string[]]$Properties, [string]$EmptyMessage = "No findings.")
    if (-not $Data -or $Data.Count -eq 0) {
        return "<tr><td colspan='$($Properties.Count)' class='empty'>$EmptyMessage</td></tr>"
    }
    $Rows = foreach ($Item in $Data) {
        $Cells = foreach ($Prop in $Properties) {
            $Val = $Item.$Prop
            if ($Val -is [datetime]) { $Val = $Val.ToString("yyyy-MM-dd") }
            if ($null -eq $Val -or "$Val" -eq "") { $Val = "N/A" }
            "<td>$([System.Web.HttpUtility]::HtmlEncode("$Val"))</td>"
        }
        "<tr>$($Cells -join '')</tr>"
    }
    return ($Rows -join "`n")
}

Add-Type -AssemblyName System.Web

$InactiveRows  = ConvertTo-TableRows -Data $InactiveUsers -Properties @("SamAccountName", "Name", "Department", "LastLogonDate") -EmptyMessage "No inactive accounts found."
$PwdRows       = ConvertTo-TableRows -Data $PasswordNeverExpires -Properties @("SamAccountName", "Name", "Department", "PasswordLastSet") -EmptyMessage "All enabled accounts have password expiration enforced."
$PrivRows      = ConvertTo-TableRows -Data $PrivilegedMembers -Properties @("GroupName", "SamAccountName", "Name", "ObjectClass") -EmptyMessage "No privileged members found."
$ComputerRows  = ConvertTo-TableRows -Data $StaleComputers -Properties @("Name", "OperatingSystem", "LastLogonDate") -EmptyMessage "No stale computer objects found."

$Html = @"
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>AD Security Audit — $($Domain.DNSRoot)</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #F7F5F0; color: #111110; margin: 0; padding: 32px; }
    .container { max-width: 1000px; margin: 0 auto; background: #FFFFFF; border: 1px solid #E2DFD8; border-radius: 6px; padding: 32px; }
    h1 { margin: 0 0 6px; font-size: 24px; letter-spacing: -0.02em; }
    .meta { color: #666; font-size: 13px; margin-bottom: 24px; }
    .grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin-bottom: 32px; }
    .card { background: #F7F5F0; border: 1px solid #E2DFD8; border-radius: 4px; padding: 14px; }
    .card .num { font-size: 26px; font-weight: 700; color: #C8553D; }
    .card .label { font-size: 12px; color: #555; margin-top: 4px; }
    h2 { font-size: 16px; border-bottom: 1px solid #E2DFD8; padding-bottom: 6px; margin-top: 28px; }
    table { width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }
    th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid #EFECE6; }
    th { background: #F7F5F0; font-weight: 600; }
    .empty { color: #2E7D32; font-style: italic; }
    .footer { margin-top: 32px; font-size: 12px; color: #777; text-align: right; }
  </style>
</head>
<body>
  <div class="container">
    <h1>Active Directory Security Audit Report</h1>
    <div class="meta">Domain: <strong>$($Domain.DNSRoot)</strong> &bull; Generated: $ReportDate &bull; Inactivity Threshold: $InactiveDays days</div>

    <div class="grid">
      <div class="card"><div class="num">$($InactiveUsers.Count)</div><div class="label">Inactive Users</div></div>
      <div class="card"><div class="num">$($PasswordNeverExpires.Count)</div><div class="label">Password Never Expires</div></div>
      <div class="card"><div class="num">$($PrivilegedMembers.Count)</div><div class="label">Privileged Accounts</div></div>
      <div class="card"><div class="num">$($StaleComputers.Count)</div><div class="label">Stale Computers</div></div>
    </div>

    <h2>1. Inactive Enabled Users (&gt; $InactiveDays days)</h2>
    <table>
      <thead><tr><th>SamAccountName</th><th>Name</th><th>Department</th><th>Last Logon</th></tr></thead>
      <tbody>$InactiveRows</tbody>
    </table>

    <h2>2. Accounts with PasswordNeverExpires Enabled</h2>
    <table>
      <thead><tr><th>SamAccountName</th><th>Name</th><th>Department</th><th>Password Last Set</th></tr></thead>
      <tbody>$PwdRows</tbody>
    </table>

    <h2>3. Privileged Group Memberships</h2>
    <table>
      <thead><tr><th>Group</th><th>SamAccountName</th><th>Name</th><th>Type</th></tr></thead>
      <tbody>$PrivRows</tbody>
    </table>

    <h2>4. Stale Computer Objects (&gt; $InactiveDays days)</h2>
    <table>
      <thead><tr><th>Computer Name</th><th>Operating System</th><th>Last Logon</th></tr></thead>
      <tbody>$ComputerRows</tbody>
    </table>

    <div class="footer">enterprise-ad-automation-hardening &bull; Generated via PowerShell</div>
  </div>
</body>
</html>
"@

Set-Content -Path $ReportFile -Value $Html -Encoding UTF8
Write-Host "[DONE] Audit report saved to: $ReportFile" -ForegroundColor Green

