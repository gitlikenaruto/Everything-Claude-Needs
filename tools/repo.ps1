# Runs tools/repo.py from this folder; no host path is stored in this file.
$launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $launcher) {
    [Console]::Error.WriteLine('Python launcher py.exe is unavailable.')
    exit 2
}

& $launcher.Source -3 -I (Join-Path $PSScriptRoot 'repo.py') @args
exit $LASTEXITCODE
