$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

$sdkRef = (Get-Content (Join-Path $root 'docker\sdk.ref') -Raw).Trim()
$cacheDir = Join-Path $root '.cache'
$sdkTar = Join-Path $cacheDir 'sdk.tar'
$sdkStamp = Join-Path $cacheDir 'sdk.ref.stamp'
New-Item -ItemType Directory -Force -Path $cacheDir | Out-Null

if (-not ((Test-Path $sdkTar) -and (Test-Path $sdkStamp) -and (((Get-Content $sdkStamp -Raw).Trim()) -eq $sdkRef))) {
    $localSdk = 'C:\Dev\PS5_PayloadSDK'
    if (Test-Path (Join-Path $localSdk '.git')) {
        git -C $localSdk archive --format=tar -o $sdkTar $sdkRef
    } else {
        $tmpRepo = Join-Path $env:TEMP "ps5-payload-sdk-$sdkRef"
        if (Test-Path $tmpRepo) { Remove-Item -Recurse -Force $tmpRepo }
        git init -q $tmpRepo
        git -C $tmpRepo fetch -q --depth 1 https://github.com/renan-marcel/PS5_PayloadSDK.git $sdkRef
        git -C $tmpRepo archive --format=tar -o $sdkTar $sdkRef
        Remove-Item -Recurse -Force $tmpRepo
    }
    Set-Content -NoNewline -Path $sdkStamp -Value $sdkRef
}

$outDir = Join-Path $root 'out'
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
docker build --progress=plain --target out --output "type=local,dest=$outDir" -f docker/Dockerfile .
if ($LASTEXITCODE -ne 0) { throw "Docker build failed ($LASTEXITCODE)" }
Get-ChildItem $outDir | Format-Table Name, Length
