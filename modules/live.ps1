$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$gp = @{}; Get-Process | % { $gp[$_.Id] = $_ }
$procs = Get-CimInstance Win32_Process | % {
  $g = $gp[[int]$_.ProcessId]
  [pscustomobject]@{
    pid = [int]$_.ProcessId; ppid = [int]$_.ParentProcessId; name = $_.Name
    path = $_.ExecutablePath; cmd = $_.CommandLine
    start = if ($_.CreationDate) { $_.CreationDate.ToString("o") } else { $null }
    cpu = if ($g -and $g.CPU) { [double]$g.CPU } else { 0 }
    mem = [int64]$_.WorkingSetSize
    title = if ($g) { $g.MainWindowTitle } else { "" }
  }
}
$conns = Get-NetTCPConnection | ? { "$($_.State)" -in "Established","Listen","SynSent" } | % {
  [pscustomobject]@{ pid = [int]$_.OwningProcess; proto = "tcp"; la = $_.LocalAddress; lp = [int]$_.LocalPort; ra = $_.RemoteAddress; rp = [int]$_.RemotePort; st = "$($_.State)" }
}
$udp = Get-NetUDPEndpoint | ? { $_.LocalAddress -notmatch '^(127\.|::1$)' } | % {
  [pscustomobject]@{ pid = [int]$_.OwningProcess; proto = "udp"; la = $_.LocalAddress; lp = [int]$_.LocalPort; ra = ""; rp = 0; st = "Listen" }
}
$base = "HKCU:\Software\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore"
$cons = foreach ($cap in "graphicsCaptureProgrammatic","graphicsCaptureWithoutBorder","webcam","microphone") {
  foreach ($root in "$base\$cap","$base\$cap\NonPackaged") {
    Get-ChildItem $root | ? { $_.PSChildName -ne "NonPackaged" } | % {
      $p = Get-ItemProperty $_.PSPath
      if ($p.LastUsedTimeStart) { [pscustomobject]@{ cap = $cap; app = $_.PSChildName; start = [int64]$p.LastUsedTimeStart; stop = [int64]$p.LastUsedTimeStop } }
    }
  }
}
ConvertTo-Json -Depth 4 -Compress -InputObject @{ procs = @($procs); conns = @(@($conns) + @($udp)); consent = @($cons) }
