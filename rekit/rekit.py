#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ReKit v1.0 — إطار فحص وتعديل بوابات التطبيقات
Universal App Gate Analyzer & Patcher

يدعم:
  • Android (APK)         — تحليل ساكن + تعديل smali + إعادة بناء وتوقيع
  • Windows (EXE / DLL)   — تحليل PE + كشف حمايات + باتش بايتات
  • وقت التشغيل (Frida)   — بايباس شامل للتطبيقات المحمية
  • الشبكة (MITM)        — التقاط وتزوير ردود سيرفر الترخيص

الاستخدام السريع:
  python rekit.py doctor
  python rekit.py apk app.apk scan
  python rekit.py apk app.apk all -o app-modded.apk
  python rekit.py exe setup.exe scan
  python rekit.py hook android -p com.app.pkg
  python rekit.py mitm --fake
"""

import argparse
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from core import apk as apk_engine
from core import pe as pe_engine
from core import report as report_engine


# ----------------------------------------------------------------------
#  ألوان وأدوات العرض
# ----------------------------------------------------------------------
class C:
    R = "\033[0m"
    B = "\033[1m"
    DIM = "\033[2m"
    RED = "\033[91m"
    GRN = "\033[92m"
    YEL = "\033[93m"
    BLU = "\033[94m"
    MAG = "\033[95m"
    CYA = "\033[96m"

    @staticmethod
    def off():
        for k in list(vars(C)):
            if k not in ("R", "off"):
                setattr(C, k, "")


if os.name == "nt" and not os.environ.get("WT_SESSION"):
    try:
        import colorama  # type: ignore
        colorama.init()
    except Exception:
        C.off()


def hr(ch="─", n=68):
    print(C.DIM + ch * n + C.R)


def title(text):
    print()
    print(C.B + C.CYA + "  " + text + C.R)
    hr()


def ok(msg):
    print("  " + C.GRN + "✔" + C.R + " " + msg)


def bad(msg):
    print("  " + C.RED + "✘" + C.R + " " + msg)


def warn(msg):
    print("  " + C.YEL + "!" + C.R + " " + msg)


def info(msg):
    print("  " + C.BLU + "›" + C.R + " " + msg)


def banner():
    print(C.B + C.MAG + r"""
   ____      _  ___ _   
  |  _ \ ___| |/ (_) |_ 
  | |_) / _ \ ' /| | __|
  |  _ <  __/ . \| | |_ 
  |_| \_\___|_|\_\_|\__|   v1.0
""" + C.R + C.DIM + "  Universal App Gate Analyzer & Patcher" + C.R)


# ----------------------------------------------------------------------
#  doctor
# ----------------------------------------------------------------------
def cmd_doctor(args):
    title("فحص المتطلبات")
    okall = True
    for name, state, detail in apk_engine.doctor():
        if state == "OK":
            ok("%-12s %s" % (name, C.DIM + detail + C.R if detail else ""))
        else:
            okall = False
            bad("%-12s مش موجود — %s" % (name, detail))

    # بايثون باكدجز
    print()
    for mod, pkg in (("pefile", "pefile"), ("lief", "lief")):
        try:
            __import__(mod)
            ok("%-12s OK" % mod)
        except ImportError:
            warn("%-12s مش منصّب — شغّل: pip install %s" % (mod, pkg))

    for tool in ("frida", "mitmdump", "adb"):
        p = shutil.which(tool)
        if p:
            ok("%-12s %s" % (tool, C.DIM + p + C.R))
        else:
            warn("%-12s مش موجود (اختياري)" % tool)

    print()
    if okall:
        print(C.GRN + C.B + "  كل الأساسيات جاهزة ✔" + C.R)
    else:
        print(C.YEL + "  فيه حاجات ناقصة — شوف فوق." + C.R)
    return 0


# ----------------------------------------------------------------------
#  APK
# ----------------------------------------------------------------------
def _project_dir(apk_path):
    base = os.path.splitext(os.path.basename(apk_path))[0]
    d = os.path.join(HERE, "work", "%s_%s" % (base, time.strftime("%H%M%S")))
    return d


def _print_scan(scan):
    f = scan["findings"]
    title("تقرير فحص APK")

    info("الحزمة        : %s" % (scan["package"] or "—"))
    info("شاشة الإقلاع  : %s" % (scan["launcher"] or "—"))
    info("إجمالي الأنشطة: %d" % len(scan["activities"]))
    print()

    if not f:
        warn("مفيش أسماء بوابات معروفة في الكود — ده مش دليل إن التطبيق محمي.")
        print(C.DIM + "     غالبًا الأسماء متغيّرة (obfuscation) — جرّب: rekit hook android" + C.R)
        if scan["login_activities"]:
            print(C.DIM + "     شاشات دخول مرشّحة: " + ", ".join(scan["login_activities"][:5]) + C.R)
        return

    print("  %-4s %-30s %-34s %s" % ("#", "الكلاس", "الميثود", "الإجراء"))
    hr()
    for i, x in enumerate(f[:80], 1):
        kind = x["kind"]
        col = {"true": C.GRN, "false": C.RED, "value": C.YEL}[kind]
        act = {"true": "TRUE", "false": "FALSE", "value": "نجاح"}[kind]
        cls = x["class"].split("/")[-1][:33]
        print("  %-4d %-30s %-34s %s%s%s"
              % (i, cls, x["method"][:33], col, act, C.R))
    if len(f) > 80:
        print(C.DIM + "  ... و %d كمان" % (len(f) - 80) + C.R)
    print()
    ok("لقيت %d نقطة فتح" % len(f))

    if scan["login_activities"]:
        print()
        warn("البوابة الخارجية (شاشة دخول): %s" % ", ".join(scan["login_activities"][:4]))


def cmd_apk(args):
    path = args.file
    if not os.path.exists(path):
        bad("الملف مش موجود: %s" % path)
        return 2

    action = args.action
    work = args.workdir or _project_dir(path)
    decoded = os.path.join(work, "decoded")

    banner()
    title("فك التغليف")
    if os.path.isdir(decoded) and not args.redecode and action != "scan":
        info("مستخدم النسخة المفكوكة: %s" % decoded)
    else:
        info("الحجم: %.1f MB" % (os.path.getsize(path) / 1048576.0))
        try:
            decoded, nores = apk_engine.decode(path, decoded)
            ok("اتفكّ في %s" % C.DIM + decoded + C.R)
            if nores:
                warn("اتفك بدون موارد (resources) — التعديل على المانيفست مش هيشتغل")
        except Exception as e:
            bad(str(e))
            return 3

    # ---- scan ----
    info("جاري فحص الميثودز...")
    t0 = time.time()
    scan = apk_engine.scan(decoded)
    ok("الفحص خلص في %.1f ثانية" % (time.time() - t0))
    _print_scan(scan)

    html_out = os.path.join(work, "report.html")
    report_engine.apk_report(scan, path, html_out)
    info("تقرير HTML: %s" % html_out)

    if action == "scan":
        return 0

    # ---- patch ----
    only = None
    if args.only:
        names = {x.strip().lower() for x in args.only.split(",") if x.strip()}
        only = {(f["class"], f["method"]) for f in scan["findings"]
                if f["method"].lower() in names}

    title("التعديل")
    applied = apk_engine.apply_patches(decoded, scan["findings"],
                                       license_tag=args.tag, only=only)
    for a in applied:
        ok("%s() → %s" % (a["method"], a["kind"]))

    # ---- redirect / launcher ----
    if args.redirect_from and args.redirect_to:
        try:
            n = apk_engine.redirect_class(decoded, args.redirect_from, args.redirect_to)
            ok("تحويل %s → %s في %d ملف" % (args.redirect_from, args.redirect_to, n))
        except Exception as e:
            bad(str(e))

    if args.launcher:
        if apk_engine.set_launcher(decoded, args.launcher):
            ok("شاشة الإقلاع بقت: %s" % args.launcher)
        else:
            bad("مش لاقي النشاط ده في المانيفست")

    if action == "patch":
        return 0

    # ---- build ----
    title("إعادة البناء")
    out_apk = args.output or os.path.join(os.path.dirname(path),
                                          os.path.splitext(os.path.basename(path))[0] + "-rekit.apk")
    try:
        built = apk_engine.build(decoded, os.path.join(work, "unsigned.apk"))
        ok("اتبنى: %.1f MB" % (os.path.getsize(built) / 1048576.0))
    except Exception as e:
        bad(str(e))
        return 4

    title("التوقيع")
    min_sdk = args.min_sdk or apk_engine.manifest_min_sdk(decoded)
    info("minSdk للتوقيع: %s" % (min_sdk if min_sdk else "من المانيفست"))
    try:
        ks = apk_engine.ensure_keystore(os.path.join(HERE, "work", "rekit.keystore"))
        apk_engine.sign(built, out_apk, ks, min_sdk=min_sdk)
        ok("اتوقّع: %s" % out_apk)
    except Exception as e:
        bad(str(e))
        return 5

    good, vout = apk_engine.verify(out_apk, min_sdk=min_sdk)
    if not good:
        bad("التوقيع اتعمل بس التحقق فشل — الملف ده مش جاهز للتسطيب")
        print(C.DIM + (vout or "")[:800] + C.R)
        return 6
    ok("التحقق نجح ✔")

    print()
    print(C.GRN + C.B + "  خلص ✔" + C.R)
    print("  الملف: " + C.CYA + out_apk + C.R)
    print(C.DIM + "  سطّبه: adb install -r \"%s\"" % out_apk + C.R)
    return 0


# ----------------------------------------------------------------------
#  EXE
# ----------------------------------------------------------------------
def cmd_exe(args):
    path = args.file
    if not os.path.exists(path):
        bad("الملف مش موجود: %s" % path)
        return 2

    banner()
    title("تحليل ملف Windows")
    info("جاري التحليل...")
    a = pe_engine.analyze(path)
    print()
    print(pe_engine.info_report(a))

    # سلاسل البوابة
    title("سلاسل البوابة (License / Login)")
    gs = pe_engine.gate_strings(path)
    if gs:
        for off, s in gs[:60]:
            s2 = s if len(s) <= 110 else s[:107] + "..."
            print("  %s%#010x%s  %s" % (C.DIM, off, C.R, s2))
        if len(gs) > 60:
            print(C.DIM + "  ... و %d كمان" % (len(gs) - 60) + C.R)
    else:
        warn("مفيش سلاسل بوابة مقروءة — الملف مشفّر/مضغوط (شوف الحمايات فوق)")

    outdir = args.workdir or os.path.join(HERE, "work",
                                          os.path.splitext(os.path.basename(path))[0])
    os.makedirs(outdir, exist_ok=True)
    html = os.path.join(outdir, "report.html")
    report_engine.pe_report(a, gs, html)
    print()
    info("تقرير HTML: %s" % html)

    if args.action == "patch":
        title("باتش بايتات")
        try:
            offs = pe_engine.patch_bytes(path, args.find, args.replace,
                                         occurrence=args.occ or 0)
            if offs:
                for o in offs:
                    ok("اتعدّل عند %#x" % o)
                info("نسخة احتياطية: %s.rekit.bak" % path)
            else:
                bad("النمط مش موجود في الملف")
        except Exception as e:
            bad(str(e))
            return 3

    if args.action == "jcc":
        title("قلب شرط قفزة")
        try:
            pe_engine.patch_jcc(path, args.offset, jump=args.jump_from, to=args.jump_to)
            ok("اتقلب %s → %s عند %#x" % (args.jump_from, args.jump_to, args.offset))
        except Exception as e:
            bad(str(e))
            return 3

    # التوصية
    print()
    title("الخطوة الجاية")
    pk = a.get("packers") or []
    packed = a.get("_packed") or bool(pk)
    if a.get("is_dotnet"):
        info("ملف .NET — استخدم: dnSpy / ILSpy للتعديل، أو rekit hook windows")
    elif packed and any(p in pk for p in ("VMProtect", "Themida/WinLicense", "Enigma Protector")):
        warn("حماية قوية (%s) — الباتش الساكن مش هينفع" % ", ".join(pk))
        info("الحل 1: rekit hook windows --exe \"%s\"" % path)
        info("الحل 2: rekit dump --exe \"%s\"  (يسحب الكود بعد فك التشفير)" % path)
    elif packed:
        warn("الملف مضغوط/مشفّر — مش هتقدر تباتشه مباشر")
        info("الحل 1: rekit dump --exe \"%s\"  → سحب من الذاكرة بعد ما يفك تشفيره" % path)
        info("الحل 2: rekit hook windows --exe \"%s\"  → بايباس وقت التشغيل" % path)
    elif pk:
        info("مغلف بـ %s — فكّه الأول: upx -d \"%s\"" % (", ".join(pk), path))
    else:
        info("الكود مكشوف — تقدر تباتش مباشر:")
        info("  rekit exe \"%s\" patch --find 0F84 --replace 9090 --occ 1" % path)
    return 0


# ----------------------------------------------------------------------
#  سحب الذاكرة (للتطبيقات المحمية)
# ----------------------------------------------------------------------
def cmd_dump(args):
    banner()
    frida = shutil.which("frida")
    if not frida:
        bad("frida مش منصّب — شغّل: pip install frida-tools")
        return 2
    if not (args.package or args.exe):
        bad("حدّد --package (أندرويد) أو --exe (ويندوز)")
        return 2

    outdir = args.dir or os.path.join(HERE, "work", "dump")
    os.makedirs(outdir, exist_ok=True)
    script = os.path.join(HERE, "hooks", "memdump.js")

    title("سحب الذاكرة")
    info("المخرج: %s" % outdir)
    info("ملاحظة: البرنامج لازم يفتح + يفضل شغال وقت السحب")
    print(C.DIM + "  (بيستنى 6 ثواني عشان يفك تشفيره)" + C.R)
    print()

    if args.exe:
        cmd = [frida, "-f", args.exe, "-l", script]
        env = dict(os.environ)
        env["REKIT_OUT"] = outdir
    else:
        cmd = [frida, "-U", "-f", args.package, "-l", script]
        env = dict(os.environ)
    try:
        subprocess.call(cmd, env=env)
    except KeyboardInterrupt:
        pass
    return 0


# ----------------------------------------------------------------------
#  Frida hooks
# ----------------------------------------------------------------------
def cmd_hook(args):
    banner()
    frida = shutil.which("frida")
    if not frida:
        bad("frida مش منصّب — شغّل: pip install frida-tools")
        return 2

    target = args.package or args.exe
    if not target:
        bad("حدّد --package (أندرويد) أو --exe (ويندوز)")
        return 2

    script = {
        "android": os.path.join(HERE, "hooks", "android.js"),
        "dump": os.path.join(HERE, "hooks", "dump.js"),
        "windows": os.path.join(HERE, "hooks", "windows.js"),
    }[args.kind]

    if not os.path.exists(script):
        bad("السكريبت مش موجود: %s" % script)
        return 2

    if args.kind == "windows":
        cmd = [frida, "-f", target, "-l", script]
    else:
        cmd = [frida, "-U", "-f", target, "-l", script]

    title("تشغيل الهوك")
    info("السكريبت: %s" % os.path.basename(script))
    info("الهدف   : %s" % target)
    print(C.DIM + "  (Ctrl+C للخروج)" + C.R)
    print()
    try:
        subprocess.call(cmd)
    except KeyboardInterrupt:
        pass
    return 0


# ----------------------------------------------------------------------
#  MITM
# ----------------------------------------------------------------------
def cmd_mitm(args):
    banner()
    if not shutil.which("mitmdump"):
        bad("mitmproxy مش منصّب — شغّل: pip install mitmproxy")
        return 2
    script = os.path.join(HERE, "mitm", "gateway.py")
    outdir = args.dir or os.path.join(HERE, "work", "mitm")
    os.makedirs(outdir, exist_ok=True)

    title("بوابة الترافيك")
    info("البروكسي: 127.0.0.1:%d" % args.port)
    info("الجلسات : %s" % outdir)
    info("الوضع   : %s" % ("تزوير كامل" if args.fake else "تعديل تلقائي"))
    print(C.DIM + "  ثبّت الشهادة من http://mitm.it على الجهاز" + C.R)
    print()
    cmd = ["mitmdump", "-s", script, "-p", str(args.port),
           "--set", "rekit_dir=%s" % outdir,
           "--set", "rekit_fake=%d" % (1 if args.fake else 0)]
    try:
        subprocess.call(cmd)
    except KeyboardInterrupt:
        pass
    return 0


# ----------------------------------------------------------------------
#  CLI
# ----------------------------------------------------------------------
def build_parser():
    p = argparse.ArgumentParser(
        prog="rekit",
        description="ReKit — إطار فحص وتعديل بوابات التطبيقات (APK / EXE)",
        epilog="أمثلة:  rekit apk app.apk all   |   rekit exe setup.exe scan",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    sub = p.add_subparsers(dest="cmd")

    sub.add_parser("doctor", help="فحص المتطلبات")

    # ---- apk ----
    a = sub.add_parser("apk", help="أندرويد (APK)")
    a.add_argument("file")
    a.add_argument("action", nargs="?", default="all",
                   choices=["scan", "patch", "all"],
                   help="scan=فحص فقط، patch=تعديل بدون بناء، all=الكل")
    a.add_argument("-o", "--output")
    a.add_argument("-w", "--workdir")
    a.add_argument("--only", help="ميثودز محددة: isLicensed,isPremium")
    a.add_argument("--tag", default="PRO", help="القيمة النصية للترخيص")
    a.add_argument("--launcher", help="خلّي النشاط ده هو الإقلاع")
    a.add_argument("--redirect-from")
    a.add_argument("--redirect-to")
    a.add_argument("--min-sdk", type=int, default=None,
                   help="minSdk للتوقيع (افتراضيًا من المانيفست)")
    a.add_argument("--redecode", action="store_true")

    # ---- exe ----
    e = sub.add_parser("exe", help="ويندوز (PE)")
    e.add_argument("file")
    e.add_argument("action", nargs="?", default="scan",
                   choices=["scan", "patch", "jcc"])
    e.add_argument("-w", "--workdir")
    e.add_argument("--find", help="بايتات هيكس: 0F8455")
    e.add_argument("--replace", help="البديل")
    e.add_argument("--occ", type=int, default=0, help="0=الكل")
    e.add_argument("--offset", type=lambda x: int(x, 0))
    e.add_argument("--jump-from", default="je")
    e.add_argument("--jump-to", default="jmp")

    # ---- hook ----
    h = sub.add_parser("hook", help="بايباس وقت التشغيل (Frida)")
    h.add_argument("kind", choices=["android", "dump", "windows"])
    h.add_argument("-p", "--package")
    h.add_argument("--exe")

    # ---- dump ----
    d = sub.add_parser("dump", help="سحب الذاكرة (للتطبيقات المحمية)")
    d.add_argument("-p", "--package")
    d.add_argument("--exe")
    d.add_argument("-d", "--dir")

    # ---- mitm ----
    m = sub.add_parser("mitm", help="بوابة الترافيك")
    m.add_argument("-p", "--port", type=int, default=8080)
    m.add_argument("--fake", action="store_true")
    m.add_argument("-d", "--dir")

    return p


def main():
    if len(sys.argv) == 1:
        banner()
        build_parser().print_help()
        return 0
    args = build_parser().parse_args()
    handlers = {
        "doctor": cmd_doctor,
        "apk": cmd_apk,
        "exe": cmd_exe,
        "hook": cmd_hook,
        "dump": cmd_dump,
        "mitm": cmd_mitm,
    }
    fn = handlers.get(args.cmd)
    if not fn:
        build_parser().print_help()
        return 0
    try:
        return fn(args) or 0
    except KeyboardInterrupt:
        print("\n" + C.YEL + "  اتوقّف بأمرك." + C.R)
        return 130
    except Exception as e:
        bad("خطأ غير متوقع: %s" % e)
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    sys.exit(main())
