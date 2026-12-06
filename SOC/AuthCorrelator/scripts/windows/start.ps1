param(
    [ValidateRange(1, 65535)][int]$Port = 8765,
    [switch]$NoBrowser,
    [switch]$CoreOnly
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$interpreter = Join-Path $project '.venv/Scripts/python.exe'
if (-not (Test-Path -LiteralPath $interpreter -PathType Leaf)) {
    throw 'Виртуальное окружение отсутствует. Запустите scripts/windows/setup.ps1.'
}

$startArgs = @('-X', 'utf8', '-m', 'authcorrelator.launch', '--port', "$Port")
if ($NoBrowser) { $startArgs += '--no-browser' }
if ($CoreOnly) {
    $startArgs = @('-X', 'utf8', '-m', 'authcorrelator.healthcheck', '--core-only')
}
Push-Location -LiteralPath $project
try {
    & $interpreter @startArgs
    $checkExit = $LASTEXITCODE
} finally {
    Pop-Location
}
exit $checkExit
