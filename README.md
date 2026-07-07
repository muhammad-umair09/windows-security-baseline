# Windows Security Baseline Setup & Hardening Engine

An enterprise-grade, automated PowerShell suite designed to assess, implement, and verify security baseline configurations on Windows environments. This framework aligns with industry gold-standards, including the **CIS Microsoft Windows Desktop Benchmarks** and **Microsoft Security Baselines**.

[![Security Architecture](https://img.shields.io/badge/Security-BlueTeam-blue.svg)](#)
[![Compliance](https://img.shields.io/badge/Compliance-CIS_Aligned-green.svg)](#)

---

## 📝 Overview

Out-of-the-box operating systems are typically tuned for maximum convenience and usability, resulting in an unnecessarily broad attack surface. This project mitigates that vulnerability risk by providing an automated, programmatic security baseline to lock down local systems. 

Designed specifically for cybersecurity students, CEH candidates, SOC beginners, and Blue Team professionals, this framework provides a production-grade infrastructure hardening experience that reduces exposure to credential harvesting, lateral movement, and unauthorized operational access.

---

## ✨ Features

- **Automated Infrastructure Hardening:** Seamlessly modifies structural system components using native PowerShell instrumentation.
- **Continuous Compliance Scanning:** Real-time dual-state execution auditing (`SecurityAssessment.ps1`) providing transparent "Before vs. After" compliance scores.
- **Enterprise Protocol Management:** Explicit programmatic deactivation of legacy, high-risk protocols like SMBv1.
- **Advanced Forensic Auditing:** Mandates complete command-line parameter tracking via Event ID 4688 logs.
- **Automated Script Sandbox:** Activates global PowerShell Transcript Logging to capture obfuscated multi-stage shellcode execution.
- **Network-Level Segmentation:** Enforces explicit firewall states across all profiles and forces RDP over Network Level Authentication (NLA).

```


### 2. Forensic Event Audit Logging

```text
[PLACEHOLDER: Insert image showing Windows Event Viewer inspecting Event 4688 with fully readable command-line arguments]

```
## 🛠️ Technology Stack

* **Orchestration Language:** PowerShell 5.1+ (Compatible with PowerShell 7.x Core)
* **Host Audit Core:** Local Security Authority Subsystem (LSASS), Registry Key Interfaces, Windows Management Instrumentation (WMI) / CIM Core Instances
* **Auditing Automation:** Native `auditpol.exe` deployment interface
* **Network Security Base:** Windows Advanced Advanced Security Data Model (`NetSecurity`)

---

## 📥 Installation

### Prerequisites

* Operating System: Windows 10, Windows 11, or Windows Server 2016+
* Execution Privileges: Local Administrative / Elevated User account access
* Environment Configuration: Execution Policies configured to support temporary operational modules

### Clone Repository

```bash
git clone https://github.com/muhammad-umair09/windows-security-baseline.git
cd windows-security-baseline

```

### Run Project Verification Pipeline

1. Open an **Elevated PowerShell Session** (Run as Administrator).
2. Bypass execution policy parameters for the current localized process scope:
```powershell
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope Process -Force

```


3. Navigate to the core execution workspace:
```powershell
cd scripts

```



---

## 🚀 Usage

Follow this strict logical verification sequence to build your portfolio metrics:

### Step 1: Establish the Baseline Pre-Audit State

Before executing the hardening baseline, analyze the default operating environment:

```powershell
.\SecurityAssessment.ps1

```

*Note: This generates a localized analytical dataset under `C:\Windows\Logs\SecurityAssessment_Report.txt` mapping unhardened host vulnerabilities.*

### Step 2: Run the Hardening Engine

Apply the security baselines system-wide:

```powershell
.\HardeningEngine.ps1

```

### Step 3: Instantiate Registry Changes

For structural system components, service entries, and network interfaces to reload cleanly, perform a system restart:

```powershell
Restart-Computer

```

### Step 4: Run Post-Hardening Compliance Audit

After rebooting, re-verify the active configuration states using an administrative shell:

```powershell
.\SecurityAssessment.ps1

```

All targets should now register as **`COMPLIANT`**.

---

## 📂 Project Structure

```text
windows-security-baseline/
│
├── .github/
│   └── workflows/
│       └── psscriptanalyzer.yml    # Automated code linting workflow
│
├── config/
│   └── security-policies.inf       # Optional localized backup template
│
├── docs/
│   └── images/                     # Graphic resources and portfolio assets
│
├── logs/
│   └── .gitkeep                    # Operational tracking folder output
│
├── scripts/
│   ├── HardeningEngine.ps1         # Core automation configuration engine
│   └── SecurityAssessment.ps1      # Audit and report evaluation matrix
│
├── .gitignore                      # Diagnostic data management file
├── LICENSE                         # Project license distribution parameters
└── README.md                       # Strategic deployment documentation

```

---

## ⚙️ Configuration

The system relies on internal structural variables within `HardeningEngine.ps1` to determine configuration rules. You can modify these parameters to fit your testing scope:

| Variables / Registry Paths | Targeted Value | Configuration Objective |
| --- | --- | --- |
| `$LogFile` | `C:\Windows\Logs\...` | Centralized tracking engine log destination. |
| `PromptOnSecureDesktop` | `1` | Forces UAC credential verification prompts to isolate tasks from standard user spaces. |
| `ProcessCreationIncludeCmdLine_Output` | `1` | Forces Event ID 4688 to capture obfuscated scripting arguments. |
| `UserAuthentication` | `1` | Enforces RDP Network Level Authentication (NLA) to drop unauthorized connections before handshakes complete. |

---

## 🔒 Security Considerations

> [!WARNING]
> **Production Notice:** This automation script is optimized for secure lab design, testing, and portfolio deployment. Turning off legacy software dependencies like the Print Spooler or forcing secure UAC desktops might impact older software solutions in production enterprise environments. Always run tests in an isolated staging workspace or Virtual Machine (VM) first.

---

## 🧪 Testing

The codebase utilizes standard testing logic to evaluate structural configurations:

```powershell
# Run localized linting tests manually using PSScriptAnalyzer
Invoke-ScriptAnalyzer -Path .\scripts\

```

---

## 🔍 Troubleshooting

### Issue: Script Execution is Blocked by System Group Policy

* **Cause:** Restricted script policies are preventing local execution.
* **Resolution:** Force a process-level bypass in your current administrative terminal window before executing scripts:
```powershell
Set-ExecutionPolicy -ExecutionPolicy Bypass -Scope Process -Force

```



### Issue: Access Denied / Critical Registry Failures

* **Cause:** Script was executed from a standard, unprivileged user terminal context.
* **Resolution:** Right-click the PowerShell application icon and select **Run as Administrator** to obtain an elevated token before executing scripts.

---

## 📈 Performance Optimization

* **Minimizing Structural Impact:** All registry changes leverage direct .NET providers to avoid heavy system calls.
* **Optimized Event Log Operations:** Event logs are size-capped at `256MB` to avoid performance degradation while maintaining adequate storage for retrospective analysis.

---

## 🗺️ Future Enhancements / Roadmap

* [ ] **Phase 2 Implementation:** Build structural backup scripts to dynamically restore default Windows values.
* [ ] **SIEM Log Forwarding:** Create centralized mapping components to ship transcript data directly into Splunk/ELK frameworks.
* [ ] **Active Directory Integration:** Convert script logic into functional Domain Controller Group Policy Objects (GPOs).

---

## 🤝 Contributing

Contributions are highly valued. To contribute to this project, follow this workflow:

1. Fork the security project repository.
2. Create your localized feature branch: `git checkout -b feature/AdvancedHardening`
3. Commit your configuration updates: `git commit -m "Added Advanced Firewall Protections"`
4. Push adjustments to the remote tracking branch: `git push origin feature/AdvancedHardening`
5. Open a professional GitHub Pull Request (PR) for review.

---

## 🎨 Code Style Guidelines

* Maintain consistent capitalization for native PowerShell cmdlets (e.g., use `Get-ItemProperty`, not `get-itemproperty`).
* Use explicit pipeline variables rather than position-dependent shorthand arguments.
* Document every functional extension block using comment-based help syntax.

---

## 💻 Git Workflow

* Main branch code updates must maintain structural alignment with production-grade baselines.
* Maintain atomic commit histories (ensure one functional change per commit to allow easy tracking and rollbacks).

---



## ⭐ Star the Repository

If this framework helped you build your portfolio or understand Windows security baseline fundamentals, please give the project a star! It helps other defenders discover the framework.

Thank you for contributing to open-source defense!

```

```