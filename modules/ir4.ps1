$ErrorActionPreference = "SilentlyContinue"
Remove-Item Alias:h -Force
function H($t){ "`n===== $t =====" }
function FT($v){ if($v -and $v -ne 0){ [DateTime]::FromFileTime($v) } else { "-" } }

foreach($cap in "graphicsCaptureProgrammatic","graphicsCaptureWithoutBorder","webcam","microphone","location"){
  H "CONSENT STORE: $cap"
  foreach($root in "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap","HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\$cap\NonPackaged"){
    Get-ChildItem $root | ? { $_.PSChildName -ne "NonPackaged" } | % {
      $p = Get-ItemProperty $_.PSPath
      $s = FT $p.LastUsedTimeStart
      if($s -ne "-"){ "{0} start={1} stop={2} val={3}" -f $_.PSChildName,$s,(FT $p.LastUsedTimeStop),$p.Value }
    } | Sort -Descending
  }
}

H "plug_daemon.py"
$pr = Get-CimInstance Win32_Process -Filter "ProcessId=13576"
"Parent: " + ((Get-CimInstance Win32_Process -Filter "ProcessId=$($pr.ParentProcessId)").CommandLine)
"Created: $($pr.CreationDate)"
$f = Get-ChildItem $env:USERPROFILE -Recurse -Filter plug_daemon.py -Depth 6 -ErrorAction SilentlyContinue | Select -First 5
$f | % { "$($_.FullName) modified=$($_.LastWriteTime) size=$($_.Length)" }
try { "Remote 52.42.215.72 -> " + [System.Net.Dns]::GetHostEntry("52.42.215.72").HostName } catch { "rDNS failed" }

H "RECENT EXECUTABLES (last 30d) in AppData/Temp/Downloads/ProgramData/Public"
$roots = "$env:LOCALAPPDATA\Temp","$env:APPDATA","$env:USERPROFILE\Downloads","C:\Users\Public","C:\ProgramData"
$cut = (Get-Date).AddDays(-30)
foreach($r in $roots){
  Get-ChildItem $r -Recurse -Force -Include *.exe,*.dll,*.scr,*.ps1,*.vbs,*.js,*.bat,*.cmd,*.hta,*.lnk -Depth 4 -ErrorAction SilentlyContinue |
   ? { $_.LastWriteTime -gt $cut -and $_.FullName -notmatch '(?i)\\(node_modules|\.cache|Code\\|Cursor|npm-cache|pip|uv\\|electron|Microsoft\\Windows\\Recent|Package Cache|Microsoft\\Windows Defender|Microsoft\\Edge|Google\\Chrome|Helium|omp|PiShift)\\' } |
   % { $sig = if($_.Extension -in '.exe','.dll','.scr'){ (Get-AuthenticodeSignature $_.FullName).Status } else { "-" }; "{0:yyyy-MM-dd} {1,-12} {2}" -f $_.LastWriteTime,$sig,$_.FullName }
}

H "HELIUM / CHROME EXTENSIONS"
foreach($b in "$env:LOCALAPPDATA\imput\Helium\User Data","$env:LOCALAPPDATA\Google\Chrome\User Data","$env:LOCALAPPDATA\Microsoft\Edge\User Data"){
  Get-ChildItem $b -Directory | ? { Test-Path "$($_.FullName)\Extensions" } | % {
    $prof = $_.Name
    Get-ChildItem "$($_.FullName)\Extensions" -Directory | % {
      $m = Get-ChildItem $_.FullName -Recurse -Filter manifest.json -Depth 1 | Select -First 1
      if($m){ $j = Get-Content $m.FullName -Raw | ConvertFrom-Json
        $perm = (@($j.permissions) + @($j.host_permissions) | ? { $_ -match '<all_urls>|\*://\*/|tabCapture|desktopCapture|debugger|nativeMessaging|webRequest|cookies|proxy|management' }) -join ','
        "{0} [{1}] {2} v{3} :: {4}" -f (Split-Path $b -Leaf),$prof,$j.name,$j.version,$perm }
    }
  }
}
H "NATIVE MESSAGING HOSTS"
"HKCU:\Software\Google\Chrome\NativeMessagingHosts","HKLM:\Software\Google\Chrome\NativeMessagingHosts","HKCU:\Software\Chromium\NativeMessagingHosts" | % { Get-ChildItem $_ | % { "$($_.PSChildName) -> $((Get-ItemProperty $_.PSPath).'(default)')" } }

H "POWERSHELL HISTORY tail (suspicious patterns)"
$hp = (Get-PSReadLineOption).HistorySavePath
Select-String -Path $hp -Pattern 'iex|Invoke-Expression|DownloadString|FromBase64|-enc |bypass|irm .*\|' | Select -Last 15 | % { $_.Line }

H "INSTALLED PROGRAMS (last 60d)"
$k = "HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*","HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*"
Get-ItemProperty $k | ? { $_.InstallDate -match '^\d{8}$' -and [datetime]::ParseExact($_.InstallDate,'yyyyMMdd',$null) -gt (Get-Date).AddDays(-60) } | Sort InstallDate -Descending | % { "$($_.InstallDate) $($_.DisplayName) [$($_.Publisher)]" }
