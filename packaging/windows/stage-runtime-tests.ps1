param([ValidateSet('arm64','x64')][string]$Architecture)
$ErrorActionPreference = 'Stop'
$target = if ($Architecture -eq 'arm64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
$tests = @(Get-ChildItem "target/$target/debug/deps/wxc_exec_real-*.exe")
if ($tests.Count -ne 1) { throw 'Expected one real-executor regression binary from the successful native tests' }
$listing = & $tests[0].FullName --list
if ($LASTEXITCODE -ne 0 -or ($listing -join "`n") -notmatch 'dryrun_processcontainer_rejects_relative_filesystem_paths') {
    throw 'The real-executor fixture does not contain the approved MXC 1.2.0 path regression'
}
. tasks/scripts/windows-runtime.ps1
Assert-StaticWindowsRuntime $tests[0].FullName $target
$destination = Join-Path $env:GITHUB_WORKSPACE "validation-$Architecture/wxc-exec-real-tests.exe"
Copy-Item -LiteralPath $tests[0].FullName -Destination $destination
Write-Output 'Staged the matching native real-executor test fixture separately from release packages.'
