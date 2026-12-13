param([string]$KeyPath = (Join-Path $env:USERPROFILE '.ssh/lab03_ed25519'))
$ErrorActionPreference = 'Stop'
$parent = Split-Path -Parent $KeyPath
if (-not $parent) { throw 'Choose a key path with a parent directory.' }
New-Item -ItemType Directory -Path $parent -Force | Out-Null
if ((Test-Path -LiteralPath $KeyPath) -or (Test-Path -LiteralPath "$KeyPath.pub")) {
    throw 'The private or public key path already exists.'
}
Write-Host 'Enter a new, nonempty passphrase when OpenSSH prompts.'
& ssh-keygen -t ed25519 -f $KeyPath -C 'lab03'
if ($LASTEXITCODE -ne 0) { throw 'OpenSSH key generation failed.' }
Write-Host "Transfer only this public key through a trusted channel: $KeyPath.pub"
