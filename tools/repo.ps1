# TTN installs this literal runner in its main checkout to satisfy the delete guard.
if ($MyInvocation.MyCommand.Path -ne 'C:\Users\hudna\Dev\github\repos\Everything-Claude-Needs\tools\repo.ps1') {
    [Console]::Error.WriteLine('This shim belongs to the main TTN checkout. Run local tools/repo.py directly from this worktree.')
    exit 2
}

$launcher = Get-Command py.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $launcher) {
    [Console]::Error.WriteLine('Python launcher py.exe is unavailable.')
    exit 2
}

& $launcher.Source -3 -I 'C:\Users\hudna\Dev\github\repos\Everything-Claude-Needs\tools\repo.py' @args
exit $LASTEXITCODE
