param([Parameter(Mandatory = $true)][string]$PathB64)
# Sentinel static analysis: observe the Authenticode signature of ONE file. The path arrives base64-encoded (UTF-8) so
# it is data, never part of a command line; it is only ever passed to -LiteralPath. Reads the file; never runs it.
$ErrorActionPreference = "Stop"
[Console]::OutputEncoding = [Text.Encoding]::UTF8
function Cert($c) {
  if (-not $c) { return $null }
  [ordered]@{
    subject    = [string]$c.Subject
    issuer     = [string]$c.Issuer
    thumbprint = [string]$c.Thumbprint
    not_before = $c.NotBefore.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    not_after  = $c.NotAfter.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  }
}
try {
  $p = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($PathB64))
  $s = Get-AuthenticodeSignature -LiteralPath $p
  $o = [ordered]@{
    ok             = $true
    status         = [string]$s.Status
    status_message = [string]$s.StatusMessage
    signature_type = [string]$s.SignatureType
    is_os_binary   = [bool]$s.IsOSBinary
    signer         = Cert $s.SignerCertificate
    timestamper    = Cert $s.TimeStamperCertificate
  }
} catch {
  $o = [ordered]@{ ok = $false; error = [string]$_.Exception.GetType().Name }
}
ConvertTo-Json -Compress -Depth 4 -InputObject $o
