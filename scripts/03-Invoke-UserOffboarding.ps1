<#
.SYNOPSIS
    Securely offboards a departing employee in Active Directory.

.DESCRIPTION
    Disables the target user account, resets the password to a random complex value,
    exports all current group memberships to an audit log before removing them
    (preserving Domain Users), stamps the Description with offboarding metadata,
    and moves the account to the DisabledUsers OU.

.PARAMETER SamAccountName
    The SamAccountName of the departing employee.

.PARAMETER TicketId
    Optional ITSM/HR ticket reference for compliance auditing.

.PARAMETER RootOU
    Root OU name created by 01-Deploy-ADStructure.ps1 (default: Corp).

.PARAMETER LogPath
    Directory where offboarding audit logs are stored.

.EXAMPLE
    .\03-Invoke-UserOffboarding.ps1 -SamAccountName "elindqvist" -TicketId "INC-2026-041" -WhatIf
    .\03-Invoke-UserOffboarding.ps1 -SamAccountName "elindqvist" -TicketId "INC-2026-041"
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param (
    [Parameter(Mandatory = $true)]
    [string]$SamAccountName,

    [Parameter(Mandatory = $false)]
    [string]$TicketId = "N/A",

    [Parameter(Mandatory = $false)]
    [string]$RootOU = "Corp",

    [Parameter(Mandatory = $false)]
    [string]$LogPath = "..\reports"
)

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "ActiveDirectory PowerShell module is required. Run on a Domain Controller or install RSAT."
    exit 1
}

Import-Module ActiveDirectory -ErrorAction Stop

# Ensure log directory exists
if (-not (Test-Path -Path $LogPath)) {
    New-Item -ItemType Directory -Path $LogPath -Force | Out-Null
}
$DateStamp = Get-Date -Format "yyyy-MM-dd"
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$LogFile = Join-Path -Path $LogPath -ChildPath "offboarding-$SamAccountName-$Timestamp.log"

function Write-Log {
    param ([string]$Message, [string]$Level = "INFO")
    $Entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
    Add-Content -Path $LogFile -Value $Entry
    switch ($Level) {
        "DONE"  { Write-Host $Entry -ForegroundColor Green }
        "WARN"  { Write-Host $Entry -ForegroundColor Yellow }
        "ERROR" { Write-Host $Entry -ForegroundColor Red }
        default { Write-Host $Entry -ForegroundColor Cyan }
    }
}

# Retrieve target user
try {
    $User = Get-ADUser -Identity $SamAccountName -Properties MemberOf, Description -ErrorAction Stop
}
catch {
    Write-Log "User '$SamAccountName' not found in Active Directory." "ERROR"
    exit 1
}

$DomainDN = (Get-ADDomain).DistinguishedName
$DisabledOU = "OU=DisabledUsers,OU=$RootOU,$DomainDN"

Write-Log "Starting offboarding for '$SamAccountName' ($($User.Name)) | Ticket: $TicketId"

# 1. Disable the account
if ($PSCmdlet.ShouldProcess($User.DistinguishedName, "Disable AD account")) {
    Disable-ADAccount -Identity $User -ErrorAction Stop
    Write-Log "Account disabled." "INFO"
}

# 2. Scramble password (32 chars) to invalidate any active sessions/credentials
$Chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*()-_=+"
$RandomPass = -join ((1..32) | ForEach-Object { $Chars[(Get-Random -Maximum $Chars.Length)] })
$SecurePass = ConvertTo-SecureString -String $RandomPass -AsPlainText -Force

if ($PSCmdlet.ShouldProcess($User.DistinguishedName, "Reset password to random 32-character value")) {
    Set-ADAccountPassword -Identity $User -Reset -NewPassword $SecurePass -ErrorAction Stop
    Write-Log "Password randomized." "INFO"
}

# 3. Audit and remove all non-primary group memberships
$Groups = Get-ADPrincipalGroupMembership -Identity $User | Where-Object { $_.Name -ne "Domain Users" }
if ($Groups.Count -gt 0) {
    Write-Log "Backing up and removing $($Groups.Count) group membership(s):" "INFO"
    foreach ($Group in $Groups) {
        Write-Log "  - Former Group: $($Group.Name)" "INFO"
        if ($PSCmdlet.ShouldProcess($Group.Name, "Remove '$SamAccountName' from group")) {
            Remove-ADGroupMember -Identity $Group -Members $User -Confirm:$false -ErrorAction Stop
        }
    }
} else {
    Write-Log "No additional group memberships found." "INFO"
}

# 4. Update Description with compliance metadata
$NewDescription = "DISABLED $DateStamp | Ticket: $TicketId | Former: $($User.Description)"
if ($NewDescription.Length -gt 1024) {
    $NewDescription = $NewDescription.Substring(0, 1024)
}
if ($PSCmdlet.ShouldProcess($User.DistinguishedName, "Update account description")) {
    Set-ADUser -Identity $User -Description $NewDescription -ErrorAction Stop
    Write-Log "Description updated with offboarding stamp." "INFO"
}

# 5. Move account to DisabledUsers OU
if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$DisabledOU'" -ErrorAction SilentlyContinue) {
    if ($PSCmdlet.ShouldProcess($User.DistinguishedName, "Move account to '$DisabledOU'")) {
        Move-ADObject -Identity $User.DistinguishedName -TargetPath $DisabledOU -ErrorAction Stop
        Write-Log "Moved account to $DisabledOU." "INFO"
    }
} else {
    Write-Log "DisabledUsers OU not found at '$DisabledOU'. Account was not moved." "WARN"
}

Write-Log "Offboarding completed successfully. Audit log saved to $LogFile" "DONE"

