# Regenerates `crates/wsecret-import/src/inflate_fixtures.rs`: golden DEFLATE
# vectors produced by .NET's `DeflateStream` (raw deflate, Optimal). Run from the
# repository root:  powershell -NoProfile -File scripts/gen-inflate-fixtures.ps1
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression

function Deflate([byte[]]$data) {
  $ms = New-Object System.IO.MemoryStream
  $ds = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionLevel]::Optimal, $true)
  $ds.Write($data, 0, $data.Length)
  $ds.Close()
  return $ms.ToArray()
}

function Hex([byte[]]$b) {
  if ($null -eq $b) { return '' }
  $sb = New-Object System.Text.StringBuilder ($b.Length * 2)
  foreach ($x in $b) { [void]$sb.Append($x.ToString('x2')) }
  return $sb.ToString()
}

function EmitHex([System.Text.StringBuilder]$out, [string]$hex, [string]$indent) {
  if ($hex.Length -le 96) {
    [void]$out.AppendLine("${indent}`"$hex`",")
    return
  }
  [void]$out.AppendLine("${indent}concat!(")
  for ($i = 0; $i -lt $hex.Length; $i += 96) {
    $chunk = $hex.Substring($i, [Math]::Min(96, $hex.Length - $i))
    [void]$out.AppendLine("${indent}    `"$chunk`",")
  }
  [void]$out.AppendLine("${indent}),")
}

$cases = [ordered]@{}
$cases['empty'] = [byte[]]@()
$cases['one_byte'] = [byte[]](0x61)
$cases['hello_repeated'] = [Text.Encoding]::ASCII.GetBytes((('hello world' + "`n") * 40))
$cases['all_bytes'] = [byte[]](0..255)
$cases['text'] = [Text.Encoding]::ASCII.GetBytes(('The quick brown fox jumps over the lazy dog. ' * 120))
$rnd = New-Object byte[] 8192
$rng = New-Object System.Random 12345
$rng.NextBytes($rnd)
$cases['random'] = $rnd
$pattern = New-Object System.Collections.Generic.List[byte]
for ($i = 0; $i -lt (24 * 1024); $i++) { $pattern.Add([byte](0x30 + ($i % 8))) }
$cases['long_matches'] = $pattern.ToArray()
$cases['zeros'] = (New-Object byte[] 5000)

$out = New-Object System.Text.StringBuilder
[void]$out.AppendLine('//! Golden DEFLATE vectors, generated once with .NET `DeflateStream`')
[void]$out.AppendLine('//! (CompressionLevel.Optimal, raw deflate, no zlib wrapper).')
[void]$out.AppendLine('//!')
[void]$out.AppendLine('//! Regenerate with `scripts/gen-inflate-fixtures.ps1`; never edit by hand --')
[void]$out.AppendLine('//! these are the reference the hand-written decoder is measured against.')
[void]$out.AppendLine('')
[void]$out.AppendLine('/// One vector: a name, the original bytes, and their raw-deflate form, both')
[void]$out.AppendLine('/// hex-encoded (decoded by the tests, so the file stays diffable).')
[void]$out.AppendLine('pub struct Vector {')
[void]$out.AppendLine("    /// Case name, also the test name suffix.")
[void]$out.AppendLine("    pub name: &'static str,")
[void]$out.AppendLine('    /// Hex of the bytes the decoder must reproduce.')
[void]$out.AppendLine("    pub plain_hex: &'static str,")
[void]$out.AppendLine('    /// Hex of the raw DEFLATE stream.')
[void]$out.AppendLine("    pub deflate_hex: &'static str,")
[void]$out.AppendLine('}')
[void]$out.AppendLine('')
[void]$out.AppendLine('/// Every vector, so the tests can iterate.')
[void]$out.AppendLine('pub static VECTORS: &[Vector] = &[')
foreach ($k in $cases.Keys) {
  $plain = [byte[]]$cases[$k]
  $comp = Deflate $plain
  [void]$out.AppendLine('    Vector {')
  [void]$out.AppendLine("        name: `"$k`",")
  [void]$out.Append('        plain_hex: ')
  EmitHex $out (Hex $plain) '        '
  [void]$out.Append('        deflate_hex: ')
  EmitHex $out (Hex $comp) '        '
  [void]$out.AppendLine('    },')
  Write-Host ("{0}: plain={1} deflate={2}" -f $k, $plain.Length, $comp.Length)
}
[void]$out.AppendLine('];')
$text = $out.ToString().Replace("`r`n", "`n")
[IO.File]::WriteAllText('crates/wsecret-import/src/inflate_fixtures.rs', $text)
