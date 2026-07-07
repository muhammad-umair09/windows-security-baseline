<#
.SYNOPSIS
    Automated Windows Security Compliance Evaluator.
.DESCRIPTION
    Audits local infrastructure parameters against expected hardened benchmarks.
    Outputs structured analytical reports in CSV and TXT configurations.
#>

# Requires -RunAsAdministrator

$ReportTxt = "C:\Windows\Logs\SecurityAssessment_Report.txt"
$ReportCsv = "C:\Windows\Logs\SecurityAssessment_Data.csv"
$Results = @()

function Audit-Control {
    param (
        [string]$ControlName,
        [string]$ExpectedValue,
        [scriptblock]$EvaluationBlock
    )
    try {
        $ActualValue = &$EvaluationBlock
        $Status = if ($ActualValue -stringmeaningfullymatches $ExpectedValue) { "COMPLIANT" } else { "NON-COMPLIANT" }
    } catch {
        $ActualValue = "Evaluation Error"
        $Status = "ERROR"
    }
    
    $Global:Results += [PSCustomObject]@{
        "Control Name"   = $ControlName
        "Expected State" = $ExpectedValue
        "Actual State"   = $ActualValue
        "Status"         = $Status
    }
}

# Helper matching logic
function -stringmeaningfullymatches ($v1, $v2) {
    return ($v1.ToString().Trim().ToLower() -eq $v2.ToString().Trim().ToLower())
}

Write-Host "Evaluating Windows Host Security Architecture..." -ForegroundColor Cyan

# Define Scopes
Audit-Control "UAC Secure Desktop Requirement" "1" { (Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System").PromptOnSecureDesktop }
Audit-Control "Windows Defender Realtime Protection" "True" { (Get-MpComputerStatus).RealTimeProtectionEnabled }
Audit-Control "Windows Defender Network Protection" "1" { (Get-MpPreference).EnableNetworkProtection }
Audit-Control "Firewall Domain Profile" "True" { (Get-NetFirewallProfile -Name Domain).Enabled }
Audit-Control "Firewall Public Profile" "True" { (Get-NetFirewallProfile -Name Public).Enabled }
Audit-Control "RDP Network Level Authentication" "1" { (Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp").UserAuthentication }
Audit-Control "SMBv1 Server Protocol Status" "False" { 
    try { (Get-WindowsOptionalFeature -Online -FeatureName "SMB1Protocol").State -eq "Enabled" } catch { $false }
}
Audit-Control "PowerShell Script Transcription Logging" "1" { 
    if(Test-Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"){
        (Get-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription").EnableTranscripting
    } else { "0" }
}
Audit-Control "Print Spooler Vulnerability Minimization" "Disabled" { (Get-Service -Name "Spooler").StartType }

# Process Visual UI Pipeline Output
Clear-Host
Write-Host "======================================================================" -ForegroundColor Yellow
Write-Host "                 WINDOWS SECURITY COMPLIANCE REPORT                   " -ForegroundColor Yellow
Write-Host "======================================================================" -ForegroundColor Yellow
Write-Host "Evaluated Time: $(Get-Date)"
Write-Host "----------------------------------------------------------------------"

foreach ($Row in $Global:Results) {
    $Color = if ($Row.Status -eq "COMPLIANT") { "Green" } else { "Red" }
    Write-Host -NoNewline "[ "
    Write-Host -NoNewline "$($Row.Status)" -ForegroundColor $Color
    Write-Host " ] $($Row.'Control Name')"
    Write-Host "       Expected: $($Row.'Expected State') | Found: $($Row.'Actual State')"
}

# Data Storage Pipelines Export
$Global:Results | Out-String | Out-File -FilePath $ReportTxt -Encoding UTF8
$Global:Results | Export-Csv -Path $ReportCsv -NoTypeInformation -Force

Write-Host "`nReports cleanly exported to:" -ForegroundColor Cyan
Write-Host " - Text Narrative format: $ReportTxt"
Write-Host " - CSV Tabular database: $ReportCsv"