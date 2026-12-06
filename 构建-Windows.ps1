# 重建 Windows 单文件程序。构建依赖与缓存留在项目的「构建」目录。
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$cache = Join-Path $root '构建'
$out = Join-Path $root '发布'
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
    --add-data (Join-Path $root 'flags;flags') `
    --name 'Diversion-Information-Windows-x64' --distpath $out `
    --workpath (Join-Path $cache 'pyinstaller-work') --specpath $cache (Join-Path $root 'app.py')
if ($LASTEXITCODE -ne 0) { throw '生成 Windows 程序失败。' }
