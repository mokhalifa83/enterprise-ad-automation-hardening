# Enterprise Active Directory Automation & Security Hardening Toolkit

A modular, production-ready PowerShell toolkit designed to standardize **Active Directory provisioning**, **user lifecycle management (onboarding/offboarding)**, and **security posture auditing** for enterprise Windows environments.

---

## Architecture & Workflow

```mermaid
flowchart LR
    A[config/ou-structure.json] --> B[01-Deploy-ADStructure.ps1]
    B --> C[Active Directory OU & RBAC Layout]
    D[config/sample-users.csv] --> E[02-New-EmployeeOnboarding.ps1]
    E --> C
    C --> F[03-Invoke-UserOffboarding.ps1]
    F --> G[DisabledUsers OU + Audit Log]
    C --> H[04-Get-ADSecurityAudit.ps1]
    H --> I[HTML Compliance Report]
```

---

## Repository Structure

```text
enterprise-ad-automation-hardening/
├── README.md
├── config/
│   ├── ou-structure.json              # Declarative OU hierarchy & RBAC groups
│   └── sample-users.csv               # Sample HR import file for onboarding
└── scripts/
    ├── 01-Deploy-ADStructure.ps1      # Idempotent OU & security group deployment
    ├── 02-New-EmployeeOnboarding.ps1  # Bulk CSV user provisioning & logging
    ├── 03-Invoke-UserOffboarding.ps1  # Secure account deactivation & group backup
    └── 04-Get-ADSecurityAudit.ps1     # Read-only security audit (HTML report)
```

---

## Key Features

- **Safety First (`-WhatIf` / `SupportsShouldProcess`):** Every state-changing script supports dry-run execution before touching production objects.
- **Idempotent Deployment:** `01-Deploy-ADStructure.ps1` safely skips existing OUs and security groups without generating errors.
- **Accidental Deletion Protection:** Newly provisioned OUs are locked against accidental deletion by default.
- **Compliance & Audit Trails:** Onboarding and offboarding actions generate timestamped logs capturing ticket references and former group memberships (GDPR/ITIL friendly).
- **Executive Reporting:** `04-Get-ADSecurityAudit.ps1` outputs a self-contained HTML report highlighting inactive users, `PasswordNeverExpires` accounts, privileged group memberships, and stale computer objects.

---

## Prerequisites

- Windows Server running **Active Directory Domain Services (AD DS)**, or a management workstation with **RSAT: Active Directory Domain Services Tools**.
- PowerShell 5.1 or later.
- Appropriate delegated AD permissions (read-only is sufficient for `04-Get-ADSecurityAudit.ps1`).

---

## Quick Start

### 1. Deploy OU Structure & RBAC Groups
```powershell
# Dry-run first
.\scripts\01-Deploy-ADStructure.ps1 -ConfigPath ".\config\ou-structure.json" -WhatIf

# Apply changes
.\scripts\01-Deploy-ADStructure.ps1 -ConfigPath ".\config\ou-structure.json"
```

### 2. Onboard New Employees (CSV)
```powershell
.\scripts\02-New-EmployeeOnboarding.ps1 -CsvPath ".\config\sample-users.csv" -WhatIf
.\scripts\02-New-EmployeeOnboarding.ps1 -CsvPath ".\config\sample-users.csv"
```

### 3. Offboard a Departing Employee
```powershell
.\scripts\03-Invoke-UserOffboarding.ps1 -SamAccountName "elindqvist" -TicketId "INC-2026-041" -WhatIf
.\scripts\03-Invoke-UserOffboarding.ps1 -SamAccountName "elindqvist" -TicketId "INC-2026-041"
```

### 4. Generate Security Audit Report
```powershell
.\scripts\04-Get-ADSecurityAudit.ps1 -InactiveDays 90 -OutputPath ".\reports"
```

---

## Author

**Mohamed Khalifa** — IT Systems, Infrastructure & Security  
Portfolio: [www.mokhalifa.online](https://www.mokhalifa.online)

