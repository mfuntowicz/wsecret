# Regenerates `crates/wsecret-import/src/fixtures.rs`: a real (deflated) .1pux
# archive built with Compress-Archive, so the container + DEFLATE + 1PUX mapping
# are tested end to end. Run from the repository root.
$ErrorActionPreference = 'Stop'

$exportData = @'
{
  "accounts": [{
    "attrs": { "name": "Wendy Appleseed", "uuid": "D4RI47B7BJDT25C2LWA7LEJLHZ" },
    "vaults": [{
      "attrs": { "name": "Personal", "type": "P" },
      "items": [
        {
          "uuid": "fkruyzrldvizuqlnavfj3gltfe",
          "state": "active",
          "categoryUuid": "001",
          "overview": { "title": "Dropbox", "url": "https://www.dropbox.com/",
                        "urls": [{ "label": "", "url": "https://www.dropbox.com/" }] },
          "details": {
            "loginFields": [
              { "value": "wendy@example.com", "designation": "username" },
              { "value": "most-secure-password-ever!", "designation": "password" }
            ],
            "notesPlain": "This is a note. *bold*!",
            "sections": [{
              "title": "Security",
              "name": "Section_oazxddhvftfknycbbmh5ntwfa4",
              "fields": [
                { "title": "PIN", "id": "1", "value": { "concealed": "12345" } },
                { "title": "one-time password", "id": "2",
                  "value": { "totp": "otpauth://totp/Dropbox:wendy?secret=JBSWY3DPEHPK3PXP&issuer=Dropbox" } }
              ]
            }]
          }
        },
        { "uuid": "document1", "state": "active", "overview": { "title": "My movie.mp4" },
          "details": { "documentAttributes": { "fileName": "My movie.mp4" } } }
      ]
    }]
  }]
}
'@
$exportAttributes = '{ "version": 3, "description": "1Password Unencrypted Export", "createdAt": 1585333569 }'

$work = Join-Path $env:TEMP ("wsecret-1pux-" + [guid]::NewGuid().ToString('n'))
New-Item -ItemType Directory -Path $work | Out-Null
[IO.File]::WriteAllText((Join-Path $work 'export.data'), $exportData)
[IO.File]::WriteAllText((Join-Path $work 'export.attributes'), $exportAttributes)
$zip = Join-Path $work 'account.1pux'
Compress-Archive -Path (Join-Path $work 'export.attributes'), (Join-Path $work 'export.data') -DestinationPath $zip -CompressionLevel Optimal
$bytes = [IO.File]::ReadAllBytes($zip)
Remove-Item -Recurse -Force $work

$sb = New-Object System.Text.StringBuilder
[void]$sb.AppendLine('//! A real `.1pux` archive, generated once by `scripts/gen-1pux-fixture.ps1`')
[void]$sb.AppendLine('//! (Compress-Archive: a deflated ZIP with `export.attributes` and `export.data`).')
[void]$sb.AppendLine('//!')
[void]$sb.AppendLine('//! Used by the end-to-end test: ZIP container -> DEFLATE -> 1PUX mapping.')
[void]$sb.AppendLine('')
[void]$sb.AppendLine('/// The archive bytes.')
[void]$sb.AppendLine('pub static ONE_PUX: &[u8] = &[')
for ($i = 0; $i -lt $bytes.Length; $i += 16) {
  $chunk = ($bytes[$i..([Math]::Min($i + 15, $bytes.Length - 1))] | ForEach-Object { '0x' + $_.ToString('x2') }) -join ', '
  [void]$sb.AppendLine("    $chunk,")
}
[void]$sb.AppendLine('];')
[IO.File]::WriteAllText('crates/wsecret-import/src/fixtures.rs', $sb.ToString().Replace("`r`n", "`n"))
Write-Host ("archive: {0} bytes" -f $bytes.Length)
