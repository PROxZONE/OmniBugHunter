# PowerShell launcher for OmniBugHunter. Works from any directory.
$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RootDir = Split-Path -Parent $ScriptDir

$venvPy = Join-Path $RootDir ".venv\Scripts\python.exe"
if (Test-Path $venvPy) {
    $py = $venvPy
} elseif (Get-Command python -ErrorAction SilentlyContinue) {
    $py = "python"
} elseif (Get-Command py -ErrorAction SilentlyContinue) {
    $py = "py"
} else {
    Write-Error "ombh: Python 3.10+ not found"
    exit 127
}

if ($env:PYTHONPATH) {
    $env:PYTHONPATH = "$RootDir;$env:PYTHONPATH"
} else {
    $env:PYTHONPATH = $RootDir
}

& $py -m ombh @args
exit $LASTEXITCODE
