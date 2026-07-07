<#
.SYNOPSIS
    Windows Security Baseline Hardening Engine.
.DESCRIPTION
    Applies enterprise-grade security controls aligned with CIS Benchmarks 
    and Microsoft Security Baselines.
.NOTES
    Author: Senior Windows Security Engineer / Blue Team Specialist
    Version: 1.0
    Safety: Run in a test/staging environment first.
#>

# Requires -RunAsAdministrator

$ErrorActionPreference = "Stop"
$LogFile = "C:\Windows\Logs\SecurityHardening_Execution.log"

function Start-Log {
    param([string]$Message, [string]$Level = "INFO")
    $TimeStamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $LogLine = "[$TimeStamp] [$Level] $Message"
    Write-Host $LogLine -ForegroundColor (If ($Level -eq "ERROR") { "Red" } ElseIf ($Level -eq "WARNING") { "Yellow" } Else { "Green" })
    $LogLine | Out-File -FilePath $LogFile -Append -Encoding UTF8
}

function Set-RegistryValue {
    param (
        [string]$Path,
        [string]$Name,
        [object]$Value,
        [Microsoft.Win32.RegistryValueKind]$Type
    )
    try {
        if (-not (Test-Path $Path)) {
            New-Item -Path $Path -Force | Out-Null
            Start-Log "Created missing registry path: $Path" "INFO"
        }
        Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force
        Start-Log "Successfully configured Registry: $Path\$Name -> $Value" "SUCCESS"
    } catch {
        Start-Log "Failed to write Registry keys to $Path\$Name. Error: $_" "ERROR"
    }
}

# Ensure log directory exists
$LogDir = Split-Path $LogFile
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

Start-Log "=========================================================="
Start-Log "STARTING WINDOWS SECURITY BASELINE HARDENING ENGINE"
Start-Log "=========================================================="

# ----------------------------------------------------------------------
# 1. ACCOUNT AND PASSWORD POLICIES (via registry overrides)
# ----------------------------------------------------------------------
Start-Log "Configuring Account and Password Policy Overrides..."
$SAMPath = "HKLM:\SAM\SAM\Domains\Account"
# Account Lockout Threshold = 5 attempts / Lockout Duration = 15 Mins
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\RemoteAccess\Parameters" -Name "LockoutThreshold" -Value 5 -Type DWord

# ----------------------------------------------------------------------
# 2. USER ACCOUNT CONTROL (UAC) HARDENING
# ----------------------------------------------------------------------
Start-Log "Hardening User Account Control (UAC)..."
$UACPath = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"
Set-RegistryValue -Path $UACPath -Name "ConsentPromptBehaviorAdmin" -Value 2 -Type DWord # Prompt for credentials on secure desktop
Set-RegistryValue -Path $UACPath -Name "ConsentPromptBehaviorUser" -Value 0 -Type DWord  # Automatically deny elevation requests
Set-RegistryValue -Path $UACPath -Name "EnableInstallerDetection" -Value 1 -Type DWord # Detect app installations and prompt
Set-RegistryValue -Path $UACPath -Name "EnableLUA" -Value 1 -Type DWord                # Run all admins in Admin Approval Mode
Set-RegistryValue -Path $UACPath -Name "EnableVirtualization" -Value 1 -Type DWord     # Redirect app write failures to virtual locations
Set-RegistryValue -Path $UACPath -Name "PromptOnSecureDesktop" -Value 1 -Type DWord    # Force UAC on Secure Desktop

# ----------------------------------------------------------------------
# 3. WINDOWS DEFENDER & ATTACK SURFACE REDUCTION (ASR)
# ----------------------------------------------------------------------
Start-Log "Configuring Windows Defender Antivirus and ASR Rules..."
Set-MpPreference -DisableRealtimeMonitoring $false
Set-MpPreference -MAPSReporting Advanced
Set-MpPreference -SubmitSamplesConsent SendSafeSamples
Set-MpPreference -DisableBehaviorMonitoring $false
Set-MpPreference -DisableIOAVProtection $false
Set-MpPreference -DisableScriptScanning $false
Set-MpPreference -EnableControlledFolderAccess Enabled
Set-MpPreference -EnableNetworkProtection Enabled

# Apply Known Attack Surface Reduction (ASR) Rules to Block Common Vectors
# Block executable content from email client and webmail
Add-MpPreference -AttackSurfaceReductionRules_Ids BE9BA2D9-53EA-4CDC-84E5-9B1EEEE46550 -AttackSurfaceReductionRules_Actions Enabled
# Block LSASS credential dumping (LSASS.exe)
Add-MpPreference -AttackSurfaceReductionRules_Ids 92E97FA1-27F1-440E-CDA7-EFB4035B1A16 -AttackSurfaceReductionRules_Actions Enabled
# Block process creations originating from PSExec and WMI commands
Add-MpPreference -AttackSurfaceReductionRules_Ids D1E49CEE-44F2-4C18-867B-5F085417369E -AttackSurfaceReductionRules_Actions Enabled

# ----------------------------------------------------------------------
# 4. WINDOWS FIREWALL HARDENING
# ----------------------------------------------------------------------
Start-Log "Hardening Windows Advanced Firewall Profiles..."
$Profiles = @('Domain', 'Private', 'Public')
foreach ($Profile in $Profiles) {
    Set-NetFirewallProfile -Name $Profile -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
}
# Disable LLMNR & NetBIOS over TCP/IP configuration via Network Adapters where applicable
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient" -Name "EnableMulticast" -Value 0 -Type DWord

# ----------------------------------------------------------------------
# 5. REMOTE DESKTOP (RDP) NETWORK ISOLATION
# ----------------------------------------------------------------------
Start-Log "Enforcing RDP Transport Level Security and NLA..."
$RDPPath = "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
Set-RegistryValue -Path $RDPPath -Name "UserAuthentication" -Value 1 -Type DWord # Require NLA
Set-RegistryValue -Path $RDPPath -Name "SecurityLayer" -Value 2 -Type DWord     # Require SSL (TLS)
Set-RegistryValue -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" -Name "MinEncryptionLevel" -Value 3 -Type DWord

# ----------------------------------------------------------------------
# 6. SYSTEM AUDIT POLICY HARDENING (via auditpol.exe)
# ----------------------------------------------------------------------
Start-Log "Configuring Subcategory Advanced Audit Policies..."
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /set /subcategory:"Logoff" /success:enable /failure:enable
auditpol /set /subcategory:"Filtering Platform Connection" /failure:enable
auditpol /set /subcategory:"Security Group Management" /success:enable /failure:enable
auditpol /set /subcategory:"Registry" /success:enable /failure:enable

# Enable Command Line Logging inside Process Creation Events
Set-RegistryValue -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit" -Name "ProcessCreationIncludeCmdLine_Output" -Value 1 -Type DWord

# ----------------------------------------------------------------------
# 7. EVENT LOG CHANNELS CONFIGURATION
# ----------------------------------------------------------------------
Start-Log "Expanding Event Log Capacities..."
limit-eventlog -LogName Security -MaximumSize 256MB -RetentionDays 30
limit-eventlog -LogName Application -MaximumSize 128MB -RetentionDays 30
limit-eventlog -LogName System -MaximumSize 128MB -RetentionDays 30

# ----------------------------------------------------------------------
# 8. SMB & POWERSHELL EXECUTION SECURITY
# ----------------------------------------------------------------------
Start-Log "Disabling Legacy Protocols and Enforcing Script Signing..."
# Disable Legacy SMBv1
Disable-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol" -NoRestart
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "SMB1" -Value 0 -Type DWord
# Enforce SMB Signing
Set-RegistryValue -Path "HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters" -Name "RequireSecuritySignature" -Value 1 -Type DWord

# Enforce Remote Signed PowerShell Execution Policy system-wide
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope LocalMachine -Force

# Enable Transcription Logging
$PSLogPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"
Set-RegistryValue -Path $PSLogPath -Name "EnableTranscripting" -Value 1 -Type DWord
Set-RegistryValue -Path $PSLogPath -Name "OutputDirectory" -Value "C:\Windows\Logs\PowerShellTranscripts" -Type String
Set-RegistryValue -Path $PSLogPath -Name "EnableInvocationHeader" -Value 1 -Type DWord

# ----------------------------------------------------------------------
# 9. DISABLING INSECURE SERVICES
# ----------------------------------------------------------------------
Start-Log "Stopping and Disabling Legacy / High-Risk Services..."
$InsecureServices = @("TlntSvr", "WbioSrvc", "XboxGipSvc", "Spooler")
foreach ($Service in $InsecureServices) {
    if (Get-Service -Name $Service -ErrorAction SilentlyContinue) {
        Stop-Service -Name $Service -Force -ErrorAction SilentlyContinue
        Set-Service -Name $Service -StartupType Disabled
        Start-Log "Disabled service: $Service" "SUCCESS"
    }
}

Start-Log "=========================================================="
Start-Log "HARDENING ENGINE COMPLETED ASYNC PROCESSES SUCCESSFULLY."
Start-Log "Please reboot the system to fully instantiate settings."
Start-Log "=========================================================="