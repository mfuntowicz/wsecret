param(
    [string]$CertificateSubject,
    [switch]$Unsigned
)

$ErrorActionPreference = "Stop"
$manifest = Join-Path $PSScriptRoot "Cargo.toml"
if ($CertificateSubject -and $Unsigned) {
    throw "Choose either -CertificateSubject or -Unsigned, not both."
}
if (-not $CertificateSubject -and -not $Unsigned) {
    throw "Specify -CertificateSubject <name> for a loadable image, or -Unsigned for a compile-only check."
}

cargo build --manifest-path $manifest --release
if ($LASTEXITCODE -ne 0) {
    throw "cargo build failed with exit code $LASTEXITCODE"
}
$dll = Join-Path $PSScriptRoot "target\release\wsecret_enclave.dll"
$sdkRoot = if ($env:WindowsSdkDir) {
    $env:WindowsSdkDir
} else {
    Join-Path ${env:ProgramFiles(x86)} "Windows Kits\10"
}
$architecture = if ($env:PROCESSOR_ARCHITECTURE -eq "ARM64") { "arm64" } else { "x64" }
$sdkBin = Get-ChildItem (Join-Path $sdkRoot "bin") -Directory |
    Where-Object { Test-Path (Join-Path $_.FullName "$architecture\veiid.exe") } |
    Sort-Object { [version]$_.Name } |
    Select-Object -Last 1
if (-not $sdkBin) {
    throw "A Windows SDK with $architecture veiid.exe is required."
}
$veiid = Join-Path $sdkBin.FullName "$architecture\veiid.exe"
& $veiid $dll
if ($LASTEXITCODE -ne 0) {
    throw "veiid failed with exit code $LASTEXITCODE"
}
if ($CertificateSubject) {
    $signtool = Join-Path $sdkBin.FullName "$architecture\signtool.exe"
    & $signtool sign /ph /fd SHA256 /n $CertificateSubject $dll
    if ($LASTEXITCODE -ne 0) {
        throw "page-hash signing failed with exit code $LASTEXITCODE"
    }
}
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot "..\..\.."))
$packageDirectory = Join-Path $workspace "target\release"
New-Item -ItemType Directory -Force $packageDirectory | Out-Null
$deliverable = Join-Path $packageDirectory "wsecret-enclave.dll"
Copy-Item $dll $deliverable -Force
Write-Output $deliverable
