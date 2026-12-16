#!/usr/bin/env bash
# ReKit — مثبّت لينكس / ماك
set -u
cd "$(dirname "$0")"
R="\033[0m"; C="\033[96m"; G="\033[92m"; Y="\033[93m"; X="\033[91m"

echo -e "\033[95m"
cat <<'B'
   ____      _  ___ _
  |  _ \ ___| |/ (_) |_
  | |_) / _ \ ' /| | __|
  |  _ <  __/ . \| | |_
  |_| \_\___|_|\_\_|\__|   v1.0
B
echo -e "$R"

head() { echo -e "\n${C}=== $* ===${R}"; }
ok()   { echo -e "  ${G}[OK]${R} $*"; }
warn() { echo -e "  ${Y}[!]${R}  $*"; }
bad()  { echo -e "  ${X}[X]${R}  $*"; }

head "فحص بايثون"
if ! command -v python3 >/dev/null; then bad "بايثون مش منصّب"; exit 1; fi
ok "$(python3 --version)"

head "تنصيب المكتبات"
for p in pefile lief frida-tools mitmproxy; do
  if python3 -m pip install --quiet --upgrade "$p" >/dev/null 2>&1; then ok "$p"; else warn "$p فشل — جرّب: pip install $p"; fi
done

head "فحص جافا"
if command -v java >/dev/null; then ok "$(java -version 2>&1 | head -1)"; else bad "جافا مش موجودة (لازمة للـAPK)"; fi

head "فحص apktool"
if command -v apktool >/dev/null; then ok "$(apktool --version 2>&1 | head -1)"
elif [ -f bin/apktool.jar ]; then ok "bin/apktool.jar"
else
  mkdir -p bin
  warn "بينزّل apktool..."
  if curl -sL -o bin/apktool.jar https://github.com/iBotPeaches/Apktool/releases/download/v2.9.3/apktool_2.9.3.jar; then ok "اتنزّل"; else bad "فشل التنزيل"; fi
fi

head "فحص Android SDK"
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ]; then
  for d in /usr/lib/android-sdk "$HOME/Android/Sdk" "$HOME/Library/Android/sdk"; do
    [ -d "$d" ] && SDK="$d" && break
  done
fi
[ -n "$SDK" ] && ok "SDK: $SDK" || warn "مفيش SDK (لازم للـAPK)"

head "تجهيز أمر التشغيل"
chmod +x rekit rekit.py 2>/dev/null
ok "شغّل:  ./rekit doctor"

head "اختبار"
python3 rekit.py doctor
echo -e "\n${G}  خلص ✔${R}\n"
