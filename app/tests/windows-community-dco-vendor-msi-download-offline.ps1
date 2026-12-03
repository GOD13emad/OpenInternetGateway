# Pure offline bounded pin-retry test. No network, OpenVPN, admin or host routes.
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'windows-community-dco-vendor-msi-download.ps1')
$root=Join-Path ([IO.Path]::GetTempPath()) ('oig-msi-policy-offline-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -ErrorAction Stop | Out-Null
try {
 $script:bytes=[Text.Encoding]::ASCII.GetBytes('synthetic-offline-msi-fixture-not-a-real-installer')
 $sha=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($script:bytes)).ToLowerInvariant()
 $destination=Join-Path $root 'pinned-fixture.msi'
 $script:tries=0
 $script:pauses=0
 $fetch={param($uri,$path)
  if($uri -cne 'https://build.openvpn.net/downloads/releases/OpenVPN-2.7.9-I001-amd64.msi'){
   throw 'OFFICIAL_HOST_REPLACED'
  }
  $script:tries+=1
  if($script:tries -eq 1){
   [IO.File]::WriteAllBytes($path,[byte[]]@(1,2,3))
   throw 'synthetic-network-timeout-after-partial-file'
  }
  [IO.File]::WriteAllBytes($path,$script:bytes)
 }
 $pause={param($seconds)
  if($seconds -ne 2){throw 'UNBOUNDED_RETRY_SLEEP'}
  $script:pauses+=1
 }
 $attempt=Invoke-PinnedVendorMsiDownload -Destination $destination -ExpectedSHA256 $sha -ExpectedBytes $script:bytes.Length -Fetch $fetch -Pause $pause
 if($attempt -ne 2 -or $script:tries -ne 2 -or $script:pauses -ne 1 -or
    (Get-FileHash $destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $sha){
  throw 'PARTIAL_RETRY_DIGEST_NOT_ACCEPTED'
 }
 $script:tries=0
 $corrupt={param($uri,$path)
  $script:tries+=1
  [IO.File]::WriteAllBytes($path,[byte[]]@(1,2,3))
 }
 try {
  Invoke-PinnedVendorMsiDownload -Destination $destination -ExpectedSHA256 $sha -ExpectedBytes $script:bytes.Length -Fetch $corrupt -Pause $pause | Out-Null
  throw 'CORRUPTED_MSI_WRONGLY_ACCEPTED'
 } catch {
  if($_.Exception.Message -cne 'VENDOR_MSI_SHA256_MISMATCH'){throw}
 }
 if($script:tries -ne 1){throw 'CORRUPT_MSI_WAS_RETRIED'}
 $script:tries=0
 $script:pauses=0
 $failed={param($uri,$path)
  $script:tries+=1
  [IO.File]::WriteAllBytes($path,[byte[]]@(4,5))
  throw 'simulated-remote-timeout'
 }
 $pause={param($seconds)
  if($seconds -ne 2 -and $seconds -ne 4){throw 'UNBOUNDED_RETRY_SLEEP'}
  $script:pauses+=1
 }
 try {
  Invoke-PinnedVendorMsiDownload -Destination $destination -ExpectedSHA256 $sha -ExpectedBytes $script:bytes.Length -Fetch $failed -Pause $pause | Out-Null
  throw 'EXHAUSTED_VENDOR_DOWNLOAD_WRONGLY_ACCEPTED'
 } catch {
  if($_.Exception.Message -cne 'PINNED_VENDOR_MSI_DOWNLOAD_UNAVAILABLE_AFTER_THREE_ATTEMPTS'){throw}
 }
 if($script:tries -ne 3 -or $script:pauses -ne 2){throw 'UNBOUNDED_VENDOR_RETRY'}
 if((Get-Item $destination).Length -ne 2){throw 'LAST_PARTIAL_FIXTURE_NOT_TRACKED'}
 Write-Output 'DCO_PINNED_VENDOR_MSI_BOUNDED_RETRY_OFFLINE_PASS'
} finally {
 Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction Stop
}
