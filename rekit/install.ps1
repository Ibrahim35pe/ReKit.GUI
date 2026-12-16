# ReKit — مثبّت ويندوز
# الاستخدام:  powershell -ExecutionPolicy Bypass -File install.ps1

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

function Head($t) { Write-Host ""; Write-Host "=== $t ===" -ForegroundColor Cyan }
function Ok($t)   { Write-Host "  [OK] $t" -ForegroundColor Green }
function Warn($t) { Write-Host "  [!]  $t" -ForegroundColor Yellow }
function Bad($t)  { Write-Host "  [X]  $t" -ForegroundColor Red }

Write-Host @"
   ____      _  ___ _
  |  _ \ ___| |/ (_) |_
  | |_) / _ \ ' /| | __|
  |  _ <  __/ . \| | |_
  |_| \_\___|_|\_\_|\__|   v1.0
"@ -ForegroundColor Magenta

# ---------------------------------------------------------------- Python
Head "فحص بايثون"
$py = $null
foreach ($c in @("python", "py", "python3")) {
    $p = Get-Command $c -ErrorAction SilentlyContinue
    if ($p) { $py = $c; break }
}
if (-not $py) {
    Bad "بايثون مش منصّب."
    Write-Host "    نزّله من https://python.org/downloads  (علّم على Add to PATH)" -ForegroundColor Yellow
    Read-Host "اضغط Enter للخروج"
    exit 1
}
$ver = & $py --version 2>&1
Ok "$ver  ($py)"

# ---------------------------------------------------------------- باكدجز بايثون
Head "تنصيب مكتبات بايثون"
$pkgs = @("pefile", "lief", "frida-tools", "mitmproxy")
foreach ($pkg in $pkgs) {
    try {
        & $py -m pip install --quiet --upgrade $pkg 2>&1 | Out-Null
        if ($LASTEXITCODE -eq 0) { Ok $pkg }
        else { Warn "$pkg فشل — جرّب يدوي: pip install $pkg" }
    } catch {
        Warn "$pkg فشل: $_"
    }
}

# ---------------------------------------------------------------- Java
Head "فحص جافا (لازم لأندرويد)"
$java = Get-Command java -ErrorAction SilentlyContinue
if ($java) { Ok ((& java -version 2>&1) | Select-Object -First 1) }
else {
    Bad "جافا مش منصّبة — محتاجها بس لو هتشتغل على APK"
    Write-Host "    نزّل JDK 17 من https://adoptium.net" -ForegroundColor Yellow
}

# ---------------------------------------------------------------- apktool
Head "تنزيل apktool"
$jar = Join-Path $root "bin\apktool.jar"
if (Test-Path $jar) {
    Ok "apktool.jar موجود"
} else {
    New-Item -ItemType Directory -Force -Path (Join-Path $root "bin") | Out-Null
    try {
        Write-Host "  بينزّل apktool 2.9.3 ..." -ForegroundColor DarkGray
        Invoke-WebRequest -Uri "https://github.com/iBotPeaches/Apktool/releases/download/v2.9.3/apktool_2.9.3.jar" `
            -OutFile $jar -UseBasicParsing
        Ok "apktool.jar اتنزّل"
    } catch {
        Warn "فشل التنزيل: $_"
        Write-Host "    نزّله يدوي من github.com/iBotPeaches/Apktool/releases وحطه في bin\apktool.jar" -ForegroundColor Yellow
    }
}

# ---------------------------------------------------------------- Android SDK
Head "فحص Android SDK"
$sdk = $env:ANDROID_HOME
if (-not $sdk) { $sdk = $env:ANDROID_SDK_ROOT }
if (-not $sdk) { $sdk = "$env:LOCALAPPDATA\Android\Sdk" }
if (Test-Path $sdk) {
    Ok "SDK: $sdk"
    [Environment]::SetEnvironmentVariable("ANDROID_HOME", $sdk, "User")
} else {
    Warn "مفيش Android SDK — محتاجه بس لإعادة بناء الـAPK"
    Write-Host "    نزّله من https://developer.android.com/studio" -ForegroundColor Yellow
}

# ---------------------------------------------------------------- شورت كت
Head "تجهيز أمر التشغيل"
$bat = Join-Path $env:USERPROFILE "rekit.cmd"
@"
@echo off
python "$root\rekit.py" %*
"@ | Set-Content -Path $bat -Encoding ASCII
Ok "الأمر: rekit  (شغّل أي نافذة جديدة بعد كده)"

# ---------------------------------------------------------------- اختبار
Head "اختبار سريع"
& $py "$root\rekit.py" doctor

Write-Host ""
Write-Host "  خلص ✔  —  اكتب:  rekit doctor" -ForegroundColor Green
Write-Host ""
Read-Host "اضغط Enter للخروج"
