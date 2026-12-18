<#
.SYNOPSIS
    Automates Active Directory user provisioning from an HR CSV import file.

.DESCRIPTION
    Reads new hire records from a CSV file, validates the target OU and department
    group, generates standardized SamAccountNames, creates AD accounts with
    temporary passwords requiring change at next logon, assigns RBAC groups,
    and writes a timestamped audit log.

.PARAMETER CsvPath
    Path to the CSV file containing new employee records.

.PARAMETER DefaultDomainSuffix
    UPN suffix used for user sign-in (defaults to the current AD domain DNS root).

.PARAMETER RootOU
    Root OU name created by 01-Deploy-ADStructure.ps1 (default: Corp).

.PARAMETER LogPath
    Directory where onboarding logs are stored.

.EXAMPLE
    .\02-New-EmployeeOnboarding.ps1 -CsvPath "..\config\sample-users.csv" -WhatIf
    .\02-New-EmployeeOnboarding.ps1 -CsvPath "..\config\sample-users.csv"
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $true)]
    [string]$CsvPath,

    [Parameter(Mandatory = $false)]
    [string]$DefaultDomainSuffix,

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

if (-not (Test-Path -Path $CsvPath)) {
    Write-Error "CSV file not found at '$CsvPath'."
    exit 1
}

$Domain = Get-ADDomain
$DomainDN = $Domain.DistinguishedName
if (-not $DefaultDomainSuffix) {
    $DefaultDomainSuffix = $Domain.DNSRoot
}

# Ensure log directory exists
if (-not (Test-Path -Path $LogPath)) {
    New-Item -ItemType Directory -Path $LogPath -Force | Out-Null
}
$Timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$LogFile = Join-Path -Path $LogPath -ChildPath "onboarding-$Timestamp.log"

function Write-Log {
    param ([string]$Message, [string]$Level = "INFO")
    $Entry = "[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] [$Level] $Message"
    Add-Content -Path $LogFile -Value $Entry
    switch ($Level) {
        "CREATED" { Write-Host $Entry -ForegroundColor Green }
        "SKIP"    { Write-Host $Entry -ForegroundColor DarkGray }
        "WARN"    { Write-Host $Entry -ForegroundColor Yellow }
        "ERROR"   { Write-Host $Entry -ForegroundColor Red }
        default   { Write-Host $Entry -ForegroundColor Cyan }
    }
}

function New-TempPassword {
    # Generates a compliant 14-character temporary password
    $Chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%&*"
    -join ((1..14) | ForEach-Object { $Chars[(Get-Random -Maximum $Chars.Length)] })
}

$Users = Import-Csv -Path $CsvPath
Write-Log "Starting onboarding for $($Users.Count) record(s) from '$CsvPath'."

foreach ($User in $Users) {
    $FirstName  = $User.FirstName.Trim()
    $LastName   = $User.LastName.Trim()
    $Department = $User.Department.Trim()
    $Title      = $User.JobTitle.Trim()
    $GroupName  = $User.SecurityGroup.Trim()

    # Build standardized SamAccountName (first initial + last name, max 20 chars)
    $BaseSam = ($FirstName.Substring(0, 1) + $LastName).ToLower() -replace '[^a-z0-9]', ''
    if ($BaseSam.Length -gt 20) {
        $BaseSam = $BaseSam.Substring(0, 20)
    }

    $DisplayName = "$FirstName $LastName"
    $UPN = "$BaseSam@$DefaultDomainSuffix"
    $TargetOU = "OU=Users,OU=$Department,OU=$RootOU,$DomainDN"

    # Skip if user already exists
    if (Get-ADUser -Filter "SamAccountName -eq '$BaseSam'" -ErrorAction SilentlyContinue) {
        Write-Log "User '$BaseSam' ($DisplayName) already exists. Skipping." "SKIP"
        continue
    }

    # Verify Target OU exists
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$TargetOU'" -ErrorAction SilentlyContinue)) {
        Write-Log "Target OU '$TargetOU' not found for '$DisplayName'. Run 01-Deploy-ADStructure.ps1 first." "ERROR"
        continue
    }

    $PlainPass = New-TempPassword
    $SecurePass = ConvertTo-SecureString -String $PlainPass -AsPlainText -Force

    if ($PSCmdlet.ShouldProcess($DisplayName, "Create AD user '$BaseSam' in '$TargetOU'")) {
        try {
            New-ADUser `
                -Name $DisplayName `
                -GivenName $FirstName `
                -Surname $LastName `
                -SamAccountName $BaseSam `
                -UserPrincipalName $UPN `
                -DisplayName $DisplayName `
                -Department $Department `
                -Title $Title `
                -Path $TargetOU `
                -AccountPassword $SecurePass `
                -ChangePasswordAtLogon $true `
                -Enabled $true `
                -ErrorAction Stop

            Write-Log "Created user '$BaseSam' ($UPN) in $TargetOU." "CREATED"

            # Assign RBAC Security Group if specified
            if ($GroupName) {
                $Group = Get-ADGroup -Identity $GroupName -ErrorAction SilentlyContinue
                if ($Group) {
                    Add-ADGroupMember -Identity $GroupName -Members $BaseSam -ErrorAction Stop
                    Write-Log "Added '$BaseSam' to group '$GroupName'." "INFO"
                } else {
                    Write-Log "Security group '$GroupName' not found for '$BaseSam'." "WARN"
                }
            }
        }
        catch {
            Write-Log "Failed to provision '$DisplayName': $_" "ERROR"
        }
    }
}

Write-Log "Onboarding workflow completed. Log saved to $LogFile"

