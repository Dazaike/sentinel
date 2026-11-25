$ErrorActionPreference = "SilentlyContinue"
Remove-Item Alias:h -Force
function H($t){ "`n===== $t =====" }

H "LISTENING PORTS"
Get-NetTCPConnection -State Listen | % { $p = Get-Process -Id $_.OwningProcess; "{0,-15} {1,-6} {2,-22} {3}" -f $_.LocalAddress,$_.LocalPort,$p.Name,$p.Path } | Sort -Unique
"UDP:"; Get-NetUDPEndpoint | ? { $_.LocalAddress -notmatch '^(127|::1)' } | % { $p = Get-Process -Id $_.OwningProcess; "{0,-15} {1,-6} {2}" -f $_.LocalAddress,$_.LocalPort,$p.Name } | Sort -Unique

H "ALL ESTABLISHED (incl LAN)"
Get-NetTCPConnection -State Established | ? { $_.RemoteAddress -notmatch '^(127\.|::1)' } | % { $p = Get-Process -Id $_.OwningProcess; "{0,-18} {1,-22} :{2}" -f $p.Name,$_.RemoteAddress,$_.RemotePort } | Sort | Get-Unique

H "HOSTS FILE (non-comment)"
Get-Content "$env:windir\System32\drivers\etc\hosts" | ? { $_ -notmatch '^\s*(#|$)' }

H "PROXY / DNS"
$i = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
"ProxyEnable=$($i.ProxyEnable) ProxyServer=$($i.ProxyServer) AutoConfigURL=$($i.AutoConfigURL)"
netsh winhttp show proxy
Get-DnsClientServerAddress -AddressFamily IPv4 | ? ServerAddresses | % { "$($_.InterfaceAlias): $($_.ServerAddresses -join ', ')" }

H "RDP / REMOTE ASSIST / WINRM / SSH"
"fDenyTSConnections=" + (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Terminal Server").fDenyTSConnections
"fAllowToGetHelp=" + (Get-ItemProperty "HKLM:\System\CurrentControlSet\Control\Remote Assistance").fAllowToGetHelp
Get-Service WinRM,sshd,TermService,RemoteRegistry | % { "$($_.Name) $($_.Status) $($_.StartType)" }

H "FIREWALL PROFILES"
Get-NetFirewallProfile | % { "$($_.Name) Enabled=$($_.Enabled) In=$($_.DefaultInboundAction)" }
H "FIREWALL INBOUND ALLOW rules for programs outside Windows/Program Files"
Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True | % {
  $app = ($_ | Get-NetFirewallApplicationFilter).Program
  if($app -and $app -ne "Any" -and $app -notmatch '(?i)^(%SystemRoot%|C:\\Windows|%windir%|System)'){ "$($_.DisplayName) :: $app" }
} | Sort -Unique

H "LOCAL USERS / ADMINS"
Get-LocalUser | % { "{0,-22} Enabled={1} LastLogon={2}" -f $_.Name,$_.Enabled,$_.LastLogon }
"Administrators:"; Get-LocalGroupMember Administrators | % { "  $($_.Name) ($($_.ObjectClass))" }
"Remote Desktop Users:"; Get-LocalGroupMember "Remote Desktop Users" | % { "  $($_.Name)" }

H "ROOT CERTS NOT IN MICROSOFT TRUSTED ROOT PROGRAM"
$sst = Join-Path $env:TEMP "sentinel_authroot.sst"
certutil -generateSSTFromWU $sst | Out-Null
if (Test-Path $sst) {
  $official = @{}
  $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
  $col.Import($sst)
  $col | % { $official[$_.Thumbprint] = 1 }
  "Microsoft list: $($official.Count) roots"
  foreach($s in "Cert:\CurrentUser\Root","Cert:\LocalMachine\Root"){
    Get-ChildItem $s | ? { -not $official[$_.Thumbprint] -and $_.Subject -notmatch 'Microsoft (Root|Authenticode|Timestamp)|Copyright \(c\) 1997 Microsoft|Symantec Enterprise Mobile' } |
      % {
        $kind = if ($_.HasPrivateKey) { "LocalKey" } elseif ($_.NotBefore -gt (Get-Date).AddYears(-3)) { "Recent" } else { "Legacy" }
        "${kind}: $s :: $($_.Subject) :: NotBefore=$($_.NotBefore.ToString('yyyy-MM-dd')) :: $($_.Thumbprint)"
      }
  }
  Remove-Item $sst -Force
} else { "Could not download Microsoft root list (offline?)" }

H "REMOTE ACCESS SOFTWARE"
$ra = 'AnyDesk|TeamViewer|RustDesk|VNC|Splashtop|ScreenConnect|ConnectWise|LogMeIn|Parsec|Chrome Remote|Ammyy|Supremo|Radmin|NoMachine|AeroAdmin|DWService|MeshAgent|Atera|NinjaRMM|Action1|SimpleHelp|Zoho Assist|Unified Remote|Sunshine|Moonlight'
Get-ItemProperty HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*,HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*,HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* | ? { $_.DisplayName -match $ra } | % { "Installed: $($_.DisplayName) $($_.DisplayVersion) date=$($_.InstallDate)" }
Get-Service | ? { $_.DisplayName -match $ra -or $_.Name -match $ra } | % { "Service: $($_.Name) $($_.Status) $($_.StartType)" }

H "REMOTE ACCESS INCOMING SESSIONS"
$logs = @("$env:APPDATA\RustDesk\log","C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\log","C:\Program Files (x86)\TeamViewer","C:\Program Files\TeamViewer")
foreach($d in $logs){
  Get-ChildItem $d -Recurse -File -Include *.log -ErrorAction SilentlyContinue | % {
    Select-String -LiteralPath $_.FullName -Pattern 'Got new connection|Connection opened from|Logged in from|login from|Rejected unauthorized' -Context 0,4 -ErrorAction SilentlyContinue | Select -Last 15 | % {
      $l = "$($_.Filename): $($_.Line.Trim())"; $l.Substring(0,[Math]::Min(250,$l.Length))
      if ($_.Line -match 'Got new connection') { $_.Context.PostContext | % { $c = "    context: $($_.Trim())"; $c.Substring(0,[Math]::Min(250,$c.Length)) } }
    }
  }
}
foreach($d in "$env:APPDATA\AnyDesk","C:\ProgramData\AnyDesk"){
  if (Test-Path "$d\connection_trace.txt") {
    Get-Content "$d\connection_trace.txt" | ? { $_ -match '\S' } | % { "AnyDesk session: " + ($_ -replace '\s{2,}', ' | ').Trim() }
  }
}
$peers = "$env:APPDATA\RustDesk\config\peers"
if (Test-Path $peers) { Get-ChildItem $peers | % { "RustDesk peer: $($_.BaseName) last=$($_.LastWriteTime)" } }
