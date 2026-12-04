# Tag-only Windows release gate. QA builds may remain unsigned; public releases may not.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $InstallerPath,
    [Parameter(Mandatory = $true)]
    [string] $ExpectedThumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not [Runtime.InteropServices.RuntimeInformation]::IsOSPlatform(
        [Runtime.InteropServices.OSPlatform]::Windows)) {
    throw 'OIG_RELEASE_SIGNATURE_WINDOWS_ONLY'
}
if ($ExpectedThumbprint -cnotmatch '^[A-Fa-f0-9]{40}$') {
    throw 'OIG_RELEASE_SIGNER_THUMBPRINT_MUST_BE_EXPLICIT_40_HEX'
}

$file = Get-Item -LiteralPath $InstallerPath -ErrorAction Stop
if ($file.PSIsContainer -or $file.Extension -ne '.exe' -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'OIG_RELEASE_SIGNER_REQUIRES_REGULAR_EXE'
}
$before = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
$signature = Get-AuthenticodeSignature -LiteralPath $file.FullName
if (-not $signature -or [string] $signature.Status -ne 'Valid') {
    throw 'OIG_RELEASE_SIGNATURE_UNTRUSTED_OR_MISSING'
}
if ([string] $signature.SignatureType -ne 'Authenticode') {
    throw 'OIG_RELEASE_SIGNATURE_MUST_BE_EMBEDDED'
}
$signer = $signature.SignerCertificate
if (-not $signer -or
        $signer.Thumbprint.ToUpperInvariant() -cne $ExpectedThumbprint.ToUpperInvariant()) {
    throw 'OIG_RELEASE_SIGNER_THUMBPRINT_MISMATCH'
}
$hasCodeSigningEku = $false
foreach ($extension in $signer.Extensions) {
    if ($extension -is [Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
        foreach ($usage in $extension.EnhancedKeyUsages) {
            if ($usage.Value -eq '1.3.6.1.5.5.7.3.3') {
                $hasCodeSigningEku = $true
            }
        }
    }
}
if (-not $hasCodeSigningEku) {
    throw 'OIG_RELEASE_SIGNER_MISSING_CODE_SIGNING_EKU'
}
$after = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
if ($before -cne $after) {
    throw 'OIG_RELEASE_INSTALLER_CHANGED_DURING_SIGNATURE_VALIDATION'
}
Write-Output ("OIG_WINDOWS_RELEASE_AUTHENTICODE_TRUSTED_SIGNER_PASS SHA256=" +
              $after + " SIGNER=" + $signer.Thumbprint.ToUpperInvariant())
