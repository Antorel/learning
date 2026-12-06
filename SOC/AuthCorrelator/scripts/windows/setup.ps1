param(
    [string]$Python,
    [string]$Wheelhouse,
    [switch]$Online
)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$project = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '../..')).Path
$venv = Join-Path $project '.venv'
$interpreter = Join-Path $venv 'Scripts/python.exe'
$versionCheck = 'import sys; sys.exit(int(sys.version_info < (3, 11)))'

if (-not (Test-Path -LiteralPath $interpreter -PathType Leaf)) {
    $launcherArgs = @()
    if (-not $Python) {
        if (Get-Command py -ErrorAction SilentlyContinue) {
            try {
                & py -3 -c $versionCheck
                if ($LASTEXITCODE -eq 0) {
                    $Python = 'py'
                    $launcherArgs = @('-3')
                }
            } catch {
                Write-Verbose "Команда py недоступна: $_"
            }
        }
        if (-not $Python) { $Python = 'python' }
    }
    & $Python @launcherArgs -c $versionCheck
    if ($LASTEXITCODE -ne 0) { throw 'Требуется Python 3.11 или новее.' }
    & $Python @launcherArgs -m venv $venv
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

& $interpreter -c $versionCheck
if ($LASTEXITCODE -ne 0) { throw 'В .venv требуется Python 3.11 или новее.' }

$pipArgs = @('-m', 'pip', '--disable-pip-version-check', 'install')
if (-not $Online) { $pipArgs += '--no-index' }
if ($Wheelhouse) {
    $pipArgs += @('--find-links', (Resolve-Path -LiteralPath $Wheelhouse).Path)
}
$pipArgs += @('-r', (Join-Path $project 'requirements.txt'))
& $interpreter @pipArgs
exit $LASTEXITCODE
