# 归途 Homing Windows 客户端构建脚本
#
# 用法（在仓库根目录或任意目录执行）：
#   pwsh scripts/build-win.ps1                 # 构建 + 打包 + 上传 .22 + HTTP 校验
#   pwsh scripts/build-win.ps1 -SkipUpload     # 只构建 + 打包
#
# 产物：
#   client-win/dist/homing-win-1.0.2-amd64.zip
#   client-win/dist/homing-win-1.0.2-amd64.zip.sha256
#
# 依赖：Go 1.27（CGO_ENABLED=0）、PowerShell 5.1+；上传需要 ssh/scp 免密到 .22。
# 注意：必须先有 exe 内嵌 manifest（Common Controls 6.0），否则 walk 创建 ToolTip 会
# 报 "TTM_ADDTOOL failed" 直接启动失败；本脚本会自动用 rsrc 生成 rsrc_windows_amd64.syso。
[CmdletBinding()]
param(
    [string]$Version = "1.0.2",
    [switch]$SkipUpload,
    [string]$RemoteHost = "gjl@192.168.9.22",
    [string]$RemoteDir = "/home/gjl/homing-image/client",
    [string]$HttpBase = "http://192.168.9.22:18082/client"
)

$ErrorActionPreference = "Stop"

# 仓库根目录（脚本位于 <repo>/scripts/）
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ClientDir = Join-Path $RepoRoot "client-win"
$DistDir = Join-Path $ClientDir "dist"
$BuildDir = Join-Path $ClientDir "build"
$StageDir = Join-Path $BuildDir "stage"
$ZipName = "homing-win-$Version-amd64.zip"
$ZipPath = Join-Path $DistDir $ZipName
$ShaPath = "$ZipPath.sha256"

function Step([string]$Text) {
    Write-Host ""
    Write-Host "==> $Text" -ForegroundColor Cyan
}

function Assert-ExitCode([string]$What) {
    if ($LASTEXITCODE -ne 0) {
        throw "$What 失败（exit code $LASTEXITCODE）"
    }
}

if (-not (Test-Path $ClientDir)) {
    throw "找不到客户端目录：$ClientDir"
}

# 1) 清理
Step "清理旧的构建 / 打包产物"
Remove-Item $StageDir -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item $BuildDir -Recurse -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
Remove-Item $ZipPath -Force -ErrorAction SilentlyContinue
Remove-Item $ShaPath -Force -ErrorAction SilentlyContinue

# 2) 资源：内嵌 manifest（Common Controls 6.0）+ 图标
#    walk 依赖 Common Controls 6；缺 manifest 时 ToolTip 初始化会失败（TTM_ADDTOOL failed）。
#    syso 已随仓库提交，离线时即便生成失败也可继续用。
Step "生成 Windows 资源（manifest + 图标）"
$Manifest = Join-Path $ClientDir "cmd\homing-win\homing-win.exe.manifest"
$IconFile = Join-Path $ClientDir "assets\homing.ico"
$Syso = Join-Path $ClientDir "cmd\homing-win\rsrc_windows_amd64.syso"
Push-Location $ClientDir
try {
    try {
        go run github.com/akavel/rsrc@v0.10.2 -arch amd64 -manifest $Manifest -ico $IconFile -o $Syso
        Assert-ExitCode "生成 rsrc.syso"
    }
    catch {
        if (-not (Test-Path $Syso)) { throw }
        Write-Warning "生成资源失败（离线？），沿用已有 $Syso"
    }
}
finally {
    Pop-Location
}

# 3) 编译（纯 Go，无 cgo）
Step "编译（CGO_ENABLED=0，windows/amd64）"
$env:CGO_ENABLED = "0"
$env:GOOS = "windows"
$env:GOARCH = "amd64"
$env:GOFLAGS = "-mod=mod"

Push-Location $ClientDir
try {
    Write-Host "-> homing-win.exe（GUI，-H=windowsgui）"
    go build -trimpath -buildvcs=false -ldflags "-s -w -H=windowsgui" -o (Join-Path $StageDir "homing-win.exe") ./cmd/homing-win
    Assert-ExitCode "编译 GUI 版"

    Write-Host "-> homing-win-console.exe（控制台诊断版）"
    go build -trimpath -buildvcs=false -ldflags "-s -w" -o (Join-Path $StageDir "homing-win-console.exe") ./cmd/homing-win
    Assert-ExitCode "编译 console 版"
}
finally {
    Pop-Location
}

# 4) 组包内容
Step "收集发布文件"
Copy-Item (Join-Path $ClientDir "third_party\wintun\wintun.dll") $StageDir -Force
Copy-Item (Join-Path $ClientDir "third_party\wintun\LICENSE.txt") (Join-Path $StageDir "wintun-LICENSE.txt") -Force
Copy-Item (Join-Path $ClientDir "assets\homing.ico") $StageDir -Force
Copy-Item (Join-Path $ClientDir "assets\README.txt") (Join-Path $StageDir "README.txt") -Force

$files = Get-ChildItem $StageDir -File | Sort-Object Name
foreach ($f in $files) {
    Write-Host ("   {0,-28} {1,10:N0} 字节" -f $f.Name, $f.Length)
}

# 5) 打 zip（文件位于 zip 根目录）
Step "打包 $ZipName"
Compress-Archive -Path (Join-Path $StageDir "*") -DestinationPath $ZipPath -CompressionLevel Optimal -Force
$hash = (Get-FileHash $ZipPath -Algorithm SHA256).Hash.ToLower()
"$hash  $ZipName" | Out-File -FilePath $ShaPath -Encoding ascii
$zipSize = (Get-Item $ZipPath).Length
Write-Host ("zip: {0}" -f $ZipPath)
Write-Host ("大小: {0:N0} 字节" -f $zipSize)
Write-Host ("SHA256: {0}" -f $hash)

# 6) 上传到 .22 并做 HTTP 校验
if ($SkipUpload) {
    Step "已跳过上传（-SkipUpload）"
    Write-Host "完成：$ZipPath"
    exit 0
}

Step "上传到 ${RemoteHost}:${RemoteDir}"
scp $ZipPath "${RemoteHost}:${RemoteDir}/"
Assert-ExitCode "scp 上传 zip"
scp $ShaPath "${RemoteHost}:${RemoteDir}/"
Assert-ExitCode "scp 上传 sha256"

Step "远端 sha256 校验"
$remoteFile = "$RemoteDir/$ZipName"
$remoteHash = (ssh $RemoteHost "sha256sum '$remoteFile'" 2>&1)
Assert-ExitCode "ssh 校验"
Write-Host ("远端: {0}" -f ($remoteHash -join " "))
if (($remoteHash -join " ") -notmatch [regex]::Escape($hash)) {
    throw "远端 sha256 与本地不一致！"
}

Step "HTTP 200 校验"
$url = "$HttpBase/$ZipName"
$status = $null
try {
    $resp = Invoke-WebRequest -Uri $url -Method Head -UseBasicParsing -TimeoutSec 30
    $status = [int]$resp.StatusCode
}
catch {
    try {
        $resp = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 120
        $status = [int]$resp.StatusCode
    }
    catch {
        throw "HTTP 校验失败：$url -> $($_.Exception.Message)"
    }
}
if ($status -ne 200) {
    throw "HTTP 校验失败：$url 返回 $status"
}
Write-Host "HTTP 校验通过：$url -> 200" -ForegroundColor Green

Write-Host ""
Write-Host "全部完成：" -ForegroundColor Green
Write-Host "  zip    : $ZipPath"
Write-Host "  sha256 : $hash"
Write-Host "  远端   : ${RemoteHost}:${RemoteDir}/$ZipName"
Write-Host "  下载   : $url"
