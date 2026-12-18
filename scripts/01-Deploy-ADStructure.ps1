<#
.SYNOPSIS
    Deploys a standardized, enterprise-ready Organizational Unit (OU) structure
    and core RBAC security groups in Active Directory.

.DESCRIPTION
    This script reads the desired OU hierarchy from a JSON configuration file
    (or uses built-in defaults), creates missing OUs with accidental deletion
    protection enabled, and provisions baseline security groups following the
    AGDLP / RBAC best practices.

.PARAMETER ConfigPath
    Optional path to a JSON config file defining the OU layout.

.PARAMETER WhatIf
    Supported via CmdletBinding (SupportsShouldProcess) for safe dry-runs.

.EXAMPLE
    .\01-Deploy-ADStructure.ps1 -WhatIf
    .\01-Deploy-ADStructure.ps1 -ConfigPath "..\config\ou-structure.json"
#>

[CmdletBinding(SupportsShouldProcess = $true)]
param (
    [Parameter(Mandatory = $false)]
    [string]$ConfigPath = "..\config\ou-structure.json"
)

# Ensure Active Directory module is available
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "ActiveDirectory PowerShell module is required. Run on a Domain Controller or install RSAT."
    exit 1
}

Import-Module ActiveDirectory -ErrorAction Stop

# Retrieve domain Distinguished Name dynamically
$DomainDN = (Get-ADDomain).DistinguishedName
Write-Host "[INFO] Target Domain: $DomainDN" -ForegroundColor Cyan

# Default enterprise structure (used if JSON config file is not found)
$DefaultStructure = @{
    RootOU = "Corp"
    Departments = @("IT", "HR", "Finance", "Operations", "Sales")
    SystemOUs = @("Workstations", "Servers", "ServiceAccounts", "DisabledUsers")
    AdminGroups = @(
        @{ Name = "GG_IT_Admins";      Description = "IT Administrators Group";        OU = "IT" }
        @{ Name = "GG_Helpdesk";       Description = "Tier 1/2 Support Desk";          OU = "IT" }
        @{ Name = "GG_HR_Staff";       Description = "Human Resources Department";     OU = "HR" }
        @{ Name = "GG_Finance_Staff";  Description = "Finance & Accounting Department";OU = "Finance" }
        @{ Name = "GG_Server_Ops";     Description = "Server Infrastructure Operators";OU = "IT" }
    )
}

# Load JSON config if available
if (Test-Path -Path $ConfigPath) {
    Write-Host "[INFO] Loading configuration from $ConfigPath" -ForegroundColor Cyan
    $Config = Get-Content -Path $ConfigPath -Raw | ConvertFrom-Json
} else {
    Write-Warning "Config file not found at '$ConfigPath'. Using built-in default structure."
    $Config = $DefaultStructure
}

# Helper function to safely create an OU
function Ensure-OU {
    param (
        [string]$Name,
        [string]$Path
    )
    $TargetDN = "OU=$Name,$Path"
    try {
        $null = Get-ADOrganizationalUnit -Identity $TargetDN -ErrorAction Stop
        Write-Host "[SKIP] OU already exists: $TargetDN" -ForegroundColor DarkGray
    }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        if ($PSCmdlet.ShouldProcess($TargetDN, "Create Organizational Unit")) {
            New-ADOrganizationalUnit -Name $Name -Path $Path -ProtectedFromAccidentalDeletion $true
            Write-Host "[CREATED] OU: $TargetDN" -ForegroundColor Green
        }
    }
    catch {
        Write-Error "Failed to check/create OU '$TargetDN': $_"
    }
}

# 1. Create Root OU (e.g., OU=Corp,DC=company,DC=local)
$RootOUName = $Config.RootOU
Ensure-OU -Name $RootOUName -Path $DomainDN
$RootOUDN = "OU=$RootOUName,$DomainDN"

# 2. Create Department OUs
foreach ($Dept in $Config.Departments) {
    Ensure-OU -Name $Dept -Path $RootOUDN
    # Standard sub-OUs for clean delegation
    Ensure-OU -Name "Users"  -Path "OU=$Dept,$RootOUDN"
    Ensure-OU -Name "Groups" -Path "OU=$Dept,$RootOUDN"
}

# 3. Create System & Lifecycle OUs
foreach ($SysOU in $Config.SystemOUs) {
    Ensure-OU -Name $SysOU -Path $RootOUDN
}

# 4. Provision Baseline Security Groups
foreach ($Grp in $Config.AdminGroups) {
    $GroupPath = "OU=Groups,OU=$($Grp.OU),$RootOUDN"
    try {
        $null = Get-ADGroup -Identity $Grp.Name -ErrorAction Stop
        Write-Host "[SKIP] Security group already exists: $($Grp.Name)" -ForegroundColor DarkGray
    }
    catch [Microsoft.ActiveDirectory.Management.ADIdentityNotFoundException] {
        if ($PSCmdlet.ShouldProcess($Grp.Name, "Create Global Security Group in $GroupPath")) {
            New-ADGroup `
                -Name $Grp.Name `
                -GroupScope Global `
                -GroupCategory Security `
                -Path $GroupPath `
                -Description $Grp.Description
            Write-Host "[CREATED] Group: $($Grp.Name) -> $GroupPath" -ForegroundColor Green
        }
    }
    catch {
        Write-Error "Failed to check/create group '$($Grp.Name)': $_"
    }
}

Write-Host "`n[DONE] Active Directory baseline structure deployment complete." -ForegroundColor Cyan

