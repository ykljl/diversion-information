# 重建 Windows 单文件程序。构建依赖与缓存留在项目的「构建」目录。
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$cache = Join-Path $root '构建'
# 两个平台共享 Android 构建配置中的发行版本，安装包按版本保存。
$config = Get-Content -LiteralPath (Join-Path $root 'android/build.gradle') -Raw
if ($config -notmatch "(?m)^\s*versionName\s+'(\d+\.\d+\.\d+(?:-beta\.\d+)?)'\s*$") {
    throw '未找到有效的发行版本。请检查 android/build.gradle 的 versionName。'
}
$version = 'v' + $Matches[1]
# 内测包由 -beta.N 后缀识别，写入独立目录。
$releaseRoot = Join-Path $root '发布'
if ($version -like '*-beta.*') { $releaseRoot = Join-Path $releaseRoot '内测' }
$out = Join-Path $releaseRoot $version
$venv = Join-Path $cache 'windows-venv'
New-Item -ItemType Directory -Force -Path $cache,$out | Out-Null
$env:PIP_CACHE_DIR = Join-Path $cache 'pip-cache'
$env:PYINSTALLER_CONFIG_DIR = Join-Path $cache 'pyinstaller-cache'
$python = Join-Path $venv 'Scripts\python.exe'
if (!(Test-Path -LiteralPath $python)) {
    py -3.13 -m venv $venv
    if ($LASTEXITCODE -ne 0) { throw '创建 Windows 构建环境失败。' }
}
& $python -m pip install 'pyinstaller==6.22.3'
if ($LASTEXITCODE -ne 0) { throw '安装 Windows 构建依赖失败。' }
& $python -m PyInstaller --noconfirm --clean --onefile --windowed --noupx `
    --add-data (Join-Path $root 'flags;flags') --add-data (Join-Path $root 'quality_web;quality_web') `
    --name "Diversion-Information-Windows-x64-$version" --distpath $out `
    --workpath (Join-Path $cache 'pyinstaller-work') --specpath $cache (Join-Path $root 'app.py')
if ($LASTEXITCODE -ne 0) { throw '生成 Windows 程序失败。' }
