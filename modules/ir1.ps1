$ErrorActionPreference = "SilentlyContinue"
Remove-Item Alias:h -Force
function H($t){ "`n===== $t =====" }

H "RUN KEYS"
$keys = @(
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
 "HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
 "HKLM:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
 "HKCU:\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run",
 "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\BootExecute"
)
foreach($k in $keys){ $p = Get-ItemProperty $k; if($p){ "[$k]"; $p.PSObject.Properties | ? { $_.Name -notlike "PS*" } | % { "  $($_.Name) = $($_.Value)" } } }
"[BootExecute] " + (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager").BootExecute

H "WINLOGON / LSA / APPINIT"
$w = Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
"Shell=$($w.Shell)"; "Userinit=$($w.Userinit)"
$cu = Get-ItemProperty "HKCU:\Software\Microsoft\Windows NT\CurrentVersion\Winlogon"; if($cu.Shell){"HKCU Shell=$($cu.Shell)"}
$a = Get-ItemProperty "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Windows"; "AppInit_DLLs=$($a.AppInit_DLLs) Load=$($a.LoadAppInit_DLLs)"
$a2 = Get-ItemProperty "HKLM:\Software\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows"; "AppInit_DLLs(32)=$($a2.AppInit_DLLs)"
$l = Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"
"LSA Auth=$($l.'Authentication Packages') Notif=$($l.'Notification Packages') Sec=$($l.'Security Packages')"
"KnownDLLs/AppCertDlls:"; Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls" | fl | Out-String

H "IFEO DEBUGGERS / SILENTEXIT"
Get-ChildItem "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\Image File Execution Options" | % { $d = (Get-ItemProperty $_.PSPath).Debugger; if($d){ "$($_.PSChildName) -> $d" } }
Get-ChildItem "HKLM:\Software\Microsoft\Windows NT\CurrentVersion\SilentProcessExit" | % { "$($_.PSChildName): " + ((Get-ItemProperty $_.PSPath).MonitorProcess) }

H "STARTUP FOLDERS"
Get-ChildItem "$env:APPDATA\Microsoft\Windows\Start Menu\Programs\Startup","$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -Force | % {
  $t = ""; if($_.Extension -eq ".lnk"){ $t = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName); $t = "$($t.TargetPath) $($t.Arguments)" }
  "$($_.FullName) -> $t" }

H "WMI PERSISTENCE"
Get-CimInstance -Namespace root\subscription -ClassName __EventFilter | % { "Filter: $($_.Name) :: $($_.Query)" }
Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer | % { "CmdConsumer: $($_.Name) :: $($_.CommandLineTemplate)" }
Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer | % { "ScriptConsumer: $($_.Name)" }
Get-CimInstance -Namespace root\subscription -ClassName __FilterToConsumerBinding | % { "Binding: $($_.Filter) -> $($_.Consumer)" }

H "NON-MICROSOFT SERVICES"
Get-CimInstance Win32_Service | % {
  $path = $_.PathName
  $exe = if($path -match '^"([^"]+)"'){ $matches[1] } else { ($path -split ' ')[0] }
  $sig = Get-AuthenticodeSignature $exe
  $signer = $sig.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1'
  if($signer -notmatch "Microsoft"){ [pscustomobject]@{Name=$_.Name;State=$_.State;Start=$_.StartMode;Sig=$sig.Status;Signer=$signer;Path=$path} }
} | Sort Sig,Name | Format-Table -AutoSize | Out-String -Width 400

H "DRIVERS (non-Microsoft, running)"
Get-CimInstance Win32_SystemDriver | ? State -eq Running | % {
  $sig = Get-AuthenticodeSignature $_.PathName
  $signer = $sig.SignerCertificate.Subject -replace '^CN=([^,]+).*','$1'
  if($signer -notmatch "Microsoft"){ "{0,-25} {1,-10} {2,-40} {3}" -f $_.Name,$sig.Status,$signer,$_.PathName }
}
