$ErrorActionPreference = "SilentlyContinue"
Remove-Item Alias:h -Force
function H($t){ "`n===== $t =====" }

H "SCHEDULED TASKS (non-Microsoft path)"
Get-ScheduledTask | ? { $_.TaskPath -notlike "\Microsoft\*" } | % {
  $acts = ($_.Actions | % { "$($_.Execute) $($_.Arguments)" }) -join " | "
  $info = $_ | Get-ScheduledTaskInfo
  "{0}{1} [{2}] last={3} :: {4}" -f $_.TaskPath,$_.TaskName,$_.State,$info.LastRunTime,$acts
}
H "MICROSOFT-PATH TASKS WITH NON-SYSTEM EXECUTABLES"
Get-ScheduledTask | ? { $_.TaskPath -like "\Microsoft\*" } | % {
  foreach($a in $_.Actions){ if($a.Execute -match '\\' -and $a.Execute -notmatch '(?i)system32|syswow64|%windir%|%systemroot%|Program Files|ProgramData\\Microsoft|^"?C:\\Windows'){ "$($_.TaskPath)$($_.TaskName) :: $($a.Execute) $($a.Arguments)" } }
}

H "UNSIGNED / INVALID-SIGNATURE RUNNING PROCESSES"
$seen=@{}
Get-Process | ? Path | % {
  if(-not $seen[$_.Path]){ $seen[$_.Path]=1
    $s = Get-AuthenticodeSignature $_.Path
    if($s.Status -ne "Valid"){ "{0,-28} {1,-6} {2,-12} {3}" -f $_.Name,$_.Id,$s.Status,$_.Path }
  }
}
H "PROCESSES WITH NO PATH (access denied/system) count"
(Get-Process | ? { -not $_.Path }).Count

H "PROCESS COMMAND LINES FOR SCRIPT HOSTS"
Get-CimInstance Win32_Process | ? { $_.Name -match '(?i)^(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|python|pythonw|node|java|javaw|wmic|certutil|bitsadmin)\.exe$' } | % { "{0,-6} parent={1,-6} {2}" -f $_.ProcessId,$_.ParentProcessId,$_.CommandLine }

H "PROCESSES RUNNING FROM TEMP / DOWNLOADS / PUBLIC / PROGRAMDATA ROOT"
Get-Process | ? { $_.Path -match '(?i)\\Temp\\|\\Downloads\\|\\Users\\Public\\|^C:\\ProgramData\\[^\\]+\.exe|\\AppData\\Roaming\\[^\\]+\.exe' } | % { "$($_.Name) $($_.Id) $($_.Path)" }

H "DEFENDER"
$svc = Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\WinDefend
$flt = Test-Path HKLM:\SYSTEM\CurrentControlSet\Services\WdFilter
$plat = Test-Path "C:\ProgramData\Microsoft\Windows Defender\Platform"
"WinDefendServiceKey=$svc WdFilterDriverKey=$flt PlatformFolder=$plat"
if (-not $svc) { "DefenderRemoved=True (service registration deleted; Defender cannot run)" }
$pol = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender"
$rtp = Get-ItemProperty "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection"
"PolicyDisableAntiVirus=$($pol.DisableAntiVirus) PolicyDisableAntiSpyware=$($pol.DisableAntiSpyware) PolicyDisableRealtimeMonitoring=$($rtp.DisableRealtimeMonitoring) PolicyDisableBehaviorMonitoring=$($rtp.DisableBehaviorMonitoring)"
if (Get-Command Get-MpComputerStatus -ErrorAction SilentlyContinue) {
  $m = Get-MpComputerStatus
  "AV=$($m.AntivirusEnabled) RTP=$($m.RealTimeProtectionEnabled) Behavior=$($m.BehaviorMonitorEnabled) IOAV=$($m.IoavProtectionEnabled) Tamper=$($m.IsTamperProtected) SigAge=$($m.AntivirusSignatureAge)d LastQuick=$($m.QuickScanEndTime) LastFull=$($m.FullScanEndTime)"
  $p = Get-MpPreference
  "ExclPaths: $($p.ExclusionPath -join '; ')"
  "ExclProc: $($p.ExclusionProcess -join '; ')"
  "ExclExt: $($p.ExclusionExtension -join '; ')"
} else { "DefenderCmdlets=Missing" }
Get-ChildItem "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions" -ErrorAction SilentlyContinue | % { $k = $_; (Get-Item $k.PSPath).Property | % { "RegExcl$($k.PSChildName): $_" } }
$av = @(Get-CimInstance -Namespace root\SecurityCenter2 -ClassName AntiVirusProduct)
if ($av.Count) { $av | % { "RegisteredAV: $($_.displayName) state=$($_.productState)" } } else { "RegisteredAV=None" }
H "DEFENDER THREAT HISTORY"
Get-MpThreatDetection | Sort InitialDetectionTime -Descending | Select -First 30 | % {
  $t = Get-MpThreat -ThreatID $_.ThreatID
  "{0} {1} action={2} :: {3}" -f $_.InitialDetectionTime,$t.ThreatName,$_.ActionSuccess,($_.Resources -join ', ')
}
H "DEFENDER EVENTS 1116/1117/5001/5007 (last 30d)"
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational';Id=1116,1117,5001,5007,5010,5012;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 40 | % { "{0} [{1}] {2}" -f $_.TimeCreated,$_.Id,(($_.Message -split "`n" | Select -First 6) -join ' ' -replace '\s+',' ').Substring(0,[Math]::Min(300,($_.Message -replace '\s+',' ').Length)) }
