# Disposable Windows OpenVPN vendor MSI download only. Never shipped as product.
# Enforce an exact newly created QA scratch directory and direct-child destination.
# Do not delete preexisting destinations or reuse partial downloads.
function Invoke-PinnedVendorMsiDownload {
 [CmdletBinding()]
 param(
  [Parameter(Mandatory)][string]$ScratchRoot,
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
    -not $Fetch -or -not $Pause -or
    -not [IO.Path]::IsPathFullyQualified($ScratchRoot) -or
    -not [IO.Path]::IsPathFullyQualified($Destination)){
  throw 'UNTRUSTED_PINNED_MSI_DOWNLOAD_ARGUMENTS'
 }
 $root=[IO.Path]::TrimEndingDirectorySeparator([IO.Path]::GetFullPath($ScratchRoot))
 $target=[IO.Path]::GetFullPath($Destination)
 $parent=[IO.Path]::GetDirectoryName($target)
 $comparison=if($IsWindows){[StringComparison]::OrdinalIgnoreCase}else{[StringComparison]::Ordinal}
 if(-not [string]::Equals($parent,$root,$comparison)){
  throw 'PINNED_VENDOR_MSI_DESTINATION_OUTSIDE_SCRATCH'
 }
 # Reject volume roots, arbitrary reused folders and any reparse-point ancestor.
 # The runner has independently required a fresh, runner-owned scratch directory.
 $leaf=[IO.Path]::GetFileName($root)
 if($root -eq [IO.Path]::GetPathRoot($root) -or
    $leaf -cnotmatch '^oig-(dco-driver|msi-policy-offline)-[a-zA-Z0-9_-]+$' -or
    -not [IO.Directory]::Exists($root)){
  throw 'PINNED_VENDOR_MSI_UNTRUSTED_SCRATCH_ROOT'
 }
 $cursor=$root
 while($cursor){
  $ancestor=Get-Item -LiteralPath $cursor -Force -ErrorAction Stop
  if(($ancestor.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
   throw 'PINNED_VENDOR_MSI_REPARSE_ROOT_REFUSED'
  }
  $up=[IO.Directory]::GetParent($cursor)
  if($null -eq $up){break}
  $cursor=$up.FullName
 }
 # No overwrite, including existing symlink or an unrelated zero-byte file.
 if($null -ne (Get-Item -LiteralPath $target -Force -ErrorAction SilentlyContinue)){
  throw 'PINNED_VENDOR_MSI_DESTINATION_EXISTS'
 }
 for($attempt=1;$attempt -le 3;$attempt++){
  $partial=Join-Path $root ('oig-vendor-msi-'+[guid]::NewGuid().ToString('N')+'.part')
  $created=$false
  try {
   # Atomic CreateNew; only this operation's disposable partial may be cleaned.
   $stream=[IO.File]::Open($partial,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   $stream.Dispose()
   $created=$true
   try {
    & $Fetch $url $partial | Out-Null
   } catch {
    if($attempt -ge 3){throw 'PINNED_VENDOR_MSI_DOWNLOAD_UNAVAILABLE_AFTER_THREE_ATTEMPTS'}
    & $Pause (2*$attempt)
    continue
   }
   $file=Get-Item -LiteralPath $partial -Force -ErrorAction Stop
   if(-not $file -or $file.PSIsContainer -or
      ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){
    throw 'PINNED_VENDOR_MSI_SYMLINK_REFUSED'
   }
   if((Get-FileHash -LiteralPath $partial -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedSHA256){
    throw 'VENDOR_MSI_SHA256_MISMATCH'
   }
   if($file.Length -ne $ExpectedBytes){throw 'VENDOR_MSI_SIZE_MISMATCH'}
   # Atomic same-directory promotion must fail if a new destination appeared.
   [IO.File]::Move($partial,$target)
   $created=$false
   return $attempt
  } finally {
   if($created){
    $owned=Get-Item -LiteralPath $partial -Force -ErrorAction SilentlyContinue
    if($null -ne $owned -and
       ($owned.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and
       -not $owned.PSIsContainer){
     [IO.File]::Delete($partial)
    }
   }
  }
 }
 throw 'PINNED_VENDOR_MSI_NOT_ACCEPTED'
}
