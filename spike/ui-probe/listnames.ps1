# List the plaintext entry key names of a wsecret store (names only, never secrets).
param([string]$Store = "C:\Users\momo-\AppData\Local\Temp\ui-vaults\store")
$bytes = [IO.File]::ReadAllBytes($Store)
Write-Host "bytes=$($bytes.Length)"
$names = @()
for ($i = 512; $i -lt $bytes.Length; $i += 512) {
    $end = $i
    while ($end -lt $bytes.Length -and $bytes[$end] -ne 0) { $end++ }
    if ($end -gt $i) {
        $len = $end - $i
        $s = [Text.Encoding]::ASCII.GetString($bytes, $i, $len)
        $names += $s
    }
}
$names | ForEach-Object { Write-Host $_ }
