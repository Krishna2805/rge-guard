# Runs every automatic check and prints a short summary; the work is in scripts\check.py.
# Needs a Python with the dev extra (pip install -e .[dev]); set RGE_DEV_PYTHON to use another one.
$py = if ($env:RGE_DEV_PYTHON) { $env:RGE_DEV_PYTHON } else { 'C:\Tools\rge-dev-venv\Scripts\python.exe' }
if (-not (Test-Path -LiteralPath $py)) { "CHECK FAILED: no Python at $py"; exit 1 }
& $py (Join-Path $PSScriptRoot 'scripts\check.py')
exit $LASTEXITCODE
