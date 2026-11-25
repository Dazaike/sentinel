param([string]$ListFile)
$ErrorActionPreference = "SilentlyContinue"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$paths = Get-Content -LiteralPath $ListFile -Encoding UTF8
$out = foreach ($p in $paths) {
  if (-not $p) { continue }
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $signer = ""
  if ($s.SignerCertificate) { $signer = $s.SignerCertificate.Subject -replace '^CN="?([^,"]+).*', '$1' }
  [pscustomobject]@{ path = [string]$p; status = "$($s.Status)"; signer = $signer }
}
ConvertTo-Json -Compress -InputObject @($out)
