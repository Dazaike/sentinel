$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$cfg = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq "Up" } | Select-Object -First 1
if (-not $cfg) { ConvertTo-Json -Compress -InputObject @{ error = "no_gateway" }; exit }
$a = $cfg.IPv4Address | Select-Object -First 1
$base = ($a.IPAddress -split "\.")[0..2] -join "."
$pings = 1..254 | ForEach-Object { (New-Object Net.NetworkInformation.Ping).SendPingAsync("$base.$_", 800) }
try { [void][Threading.Tasks.Task]::WaitAll($pings) } catch {}
$alive = @($pings | Where-Object { $_.Status -eq "RanToCompletion" -and $_.Result.Status -eq "Success" } | ForEach-Object { $_.Result.Address.ToString() })
$nb = @(Get-NetNeighbor -AddressFamily IPv4 -InterfaceIndex $cfg.InterfaceIndex | Where-Object { $_.IPAddress -like "$base.*" -and "$($_.State)" -ne "Unreachable" } |
  ForEach-Object { @{ ip = $_.IPAddress; mac = $_.LinkLayerAddress; state = "$($_.State)" } })
ConvertTo-Json -Compress -Depth 4 -InputObject @{
  interface = @{ ip = $a.IPAddress; prefix = $a.PrefixLength; gateway = $cfg.IPv4DefaultGateway[0].NextHop; mac = $cfg.NetAdapter.MacAddress; alias = $cfg.InterfaceAlias }
  alive = $alive; neighbors = $nb }
