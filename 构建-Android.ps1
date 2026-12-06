# 使用已安装至项目「构建」目录的 JDK、Android SDK 和 Gradle 构建签名 APK。
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
$tools = Join-Path $root '构建'
# 两个平台共享 Android 构建配置中的发行版本，安装包按版本保存。
$config = Get-Content -LiteralPath (Join-Path $root 'android/build.gradle') -Raw
if ($config -notmatch "(?m)^\s*versionName\s+'(\d+\.\d+\.\d+(?:-beta\.\d+)?)'\s*$") {
    throw '未找到有效的发行版本。请检查 android/build.gradle 的 versionName。'
}
$version = 'v' + $Matches[1]
# 内测包由 -beta.N 后缀识别，写入独立目录。
$releaseRoot = Join-Path $root '发布'
if ($version -like '*-beta.*') { $releaseRoot = Join-Path $releaseRoot '内测' }
$release = Join-Path $releaseRoot $version
$env:JAVA_HOME = (Get-ChildItem -LiteralPath (Join-Path $tools 'jdk') -Directory | Select-Object -First 1).FullName
$env:GRADLE_USER_HOME = Join-Path $tools 'gradle-cache'
$env:ANDROID_HOME = Join-Path $tools 'android-sdk'
$env:ANDROID_USER_HOME = Join-Path $tools 'android-user'
$javaTemp = Join-Path $tools 'java-temp'
$env:JAVA_TOOL_OPTIONS = "-Djava.io.tmpdir=`"$javaTemp`""
$keys = Join-Path $tools 'android-signing'
New-Item -ItemType Directory -Force -Path $keys,$release,$javaTemp | Out-Null
$key = Join-Path $keys 'routetest.p12'
$passwordFile = Join-Path $keys 'password.dpapi'
$gradle = Join-Path $tools 'gradle\gradle-8.13\bin\gradle.bat'
$env:ROUTETEST_SIGNING_FILE = $key
try {
    if (Test-Path -LiteralPath $key) {
        $stored = (Get-Content -LiteralPath $passwordFile -Raw).Trim() | ConvertTo-SecureString
        $env:ROUTETEST_SIGNING_PASSWORD = [System.Net.NetworkCredential]::new('', $stored).Password
    } else {
        # 以 Windows 当前用户的 DPAPI 加密口令，签名密钥独立留在构建区。
        $random = [byte[]]::new(32)
        [System.Security.Cryptography.RandomNumberGenerator]::Fill($random)
        $env:ROUTETEST_SIGNING_PASSWORD = [Convert]::ToBase64String($random)
        & (Join-Path $env:JAVA_HOME 'bin\keytool.exe') -genkeypair -keystore $key -storetype PKCS12 `
            -storepass:env ROUTETEST_SIGNING_PASSWORD -alias routetest -keyalg RSA -keysize 3072 `
            -validity 10000 -dname 'CN=Network Route Test'
        if ($LASTEXITCODE -ne 0) { throw '创建安卓签名密钥失败。' }
        $env:ROUTETEST_SIGNING_PASSWORD | ConvertTo-SecureString -AsPlainText -Force |
            ConvertFrom-SecureString | Set-Content -Encoding ascii -LiteralPath $passwordFile
    }
    & $gradle -p (Join-Path $root 'android') --console plain assembleRelease
    if ($LASTEXITCODE -ne 0) { throw '生成安卓安装包失败。' }
    $apk = Join-Path $root 'android\build\outputs\apk\release\android-release.apk'
    if (!(Test-Path -LiteralPath $apk)) {
        $apk = (Get-ChildItem -LiteralPath (Split-Path -Parent $apk) -Filter '*-release.apk' |
            Select-Object -First 1).FullName
    }
    if (!$apk) { throw '找不到已签名的安卓安装包。' }
    $output = Join-Path $release "Diversion-Information-Android-$version.apk"
    $signTool = Join-Path $env:ANDROID_HOME 'build-tools\35.0.0\apksigner.bat'
    & $signTool verify --verbose $apk
    if ($LASTEXITCODE -ne 0) { throw '安卓签名验证失败。' }
    Copy-Item -LiteralPath $apk -Destination $output -Force
} finally {
    Remove-Item Env:\ROUTETEST_SIGNING_PASSWORD,Env:\ROUTETEST_SIGNING_FILE -ErrorAction SilentlyContinue
}
