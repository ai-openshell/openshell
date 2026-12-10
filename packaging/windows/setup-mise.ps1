param([ValidateSet('arm64','x64')][string]$Architecture)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$version='2026.12.6'
$digests=@{
    arm64='73a65913a2c89a5b51b895409d29519f0faf358b196d17a2b03066aaed299246'
    x64='fb7f1e496c64343c94170e21a21a2d8ec944df98930c3b608d043ed4281a85b2'
}
$archive=Join-Path $env:RUNNER_TEMP "mise-$Architecture.zip"
Invoke-WebRequest -UseBasicParsing -Uri "https://github.com/jdx/mise/releases/download/v$version/mise-v$version-windows-$Architecture.zip" -OutFile $archive
if ((Get-FileHash $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne $digests[$Architecture]) {throw 'mise archive checksum mismatch'}
$destination=Join-Path $env:RUNNER_TEMP 'release-mise'
Expand-Archive -LiteralPath $archive -DestinationPath $destination
$executables=@(Get-ChildItem $destination -Recurse -Filter mise.exe)
if ($executables.Count -ne 1) {throw 'Unexpected mise archive contents'}
$mise=$executables[0].FullName
$executables[0].DirectoryName >> $env:GITHUB_PATH
(Join-Path $env:LOCALAPPDATA 'mise\shims') >> $env:GITHUB_PATH
'MISE_EXPERIMENTAL=1' >> $env:GITHUB_ENV
'MISE_YES=1' >> $env:GITHUB_ENV
"MISE_TRUSTED_CONFIG_PATHS=$((Get-Location).Path)" >> $env:GITHUB_ENV
& $mise --version
if ($LASTEXITCODE -ne 0) {throw 'mise did not launch'}
& $mise trust
if ($LASTEXITCODE -ne 0) {throw 'mise source trust setup failed'}
