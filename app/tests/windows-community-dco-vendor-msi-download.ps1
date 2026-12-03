# Disposable Windows OpenVPN vendor MSI download only. Never shipped as product.
# Caller performs exact GitHub-hosted runner / owner isolation checks BEFORE this
# function is loaded, and supplies its fixed approved SHA256, size and path.
function Invoke-PinnedVendorMsiDownload {
 [CmdletBinding()]
 param(
  [Parameter(Mandatory)][string]$Destination,
  [Parameter(Mandatory)][string]$ExpectedSHA256,
  [Parameter(Mandatory)][long]$ExpectedBytes,
  [scriptblock]$Fetch={param($uri,$dest)
   Invoke-WebRequest -Uri $uri -OutFile $dest -TimeoutSec 90 -MaximumRedirection 0 -ErrorAction Stop | Out-Null
  },
  [scriptblock]$Pause={param($seconds) Start-Sleep -Seconds $seconds}
 )
 $url='https://build.openvpn.net/downloads/releases/OpenVPN-2.7.9-I001-amd64.msi'
 if($ExpectedSHA256 -cnotmatch '^[0-9a-f]{64}$' -or $ExpectedBytes -lt 1 -or
    -not $Fetch -or -not $Pause -or -not [IO.Path]::IsPathFullyQualified($Destination)){
  throw 'UNTRUSTED_PINNED_MSI_DOWNLOAD_ARGUMENTS'
 }
 for($attempt=1;$attempt -le 3;$attempt++){
  # The *only* file removed here is this owned private scratch target.
  # Never reuse a previous partial payload or any file outside scratch.
  if(Test-Path -LiteralPath $Destination){
   Remove-Item -LiteralPath $Destination -Force -ErrorAction Stop
  }
  try{
   & $Fetch $url $Destination | Out-Null
  }catch{
   if($attempt -ge 3){throw 'PINNED_VENDOR_MSI_DOWNLOAD_UNAVAILABLE_AFTER_THREE_ATTEMPTS'}
   & $Pause (2*$attempt)
   continue
  }
  if(-not(Test-Path -LiteralPath $Destination -PathType Leaf)){
   throw 'PINNED_VENDOR_MSI_DOWNLOAD_MISSING'
  }
  $file=Get-Item -LiteralPath $Destination -ErrorAction Stop
  if($file.LinkType){throw 'PINNED_VENDOR_MSI_SYMLINK_REFUSED'}
  if((Get-FileHash -LiteralPath $Destination -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSHA256){
   throw 'VENDOR_MSI_SHA256_MISMATCH'
  }
  if($file.Length -ne $ExpectedBytes){throw 'VENDOR_MSI_SIZE_MISMATCH'}
  return $attempt
 }
 throw 'PINNED_VENDOR_MSI_NOT_ACCEPTED'
}
