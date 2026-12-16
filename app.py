#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
ReKit GUI  —  واجهة رسومية عربية (RTL) لمحرك ReKit
بتشتغل في نافذة المتصفح على 127.0.0.1 — مفيش أوامر خالص.
"""

import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import webbrowser
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

# ----------------------------------------------------------------------
#  المسارات
# ----------------------------------------------------------------------
BASE = os.path.dirname(os.path.abspath(__file__))
REKIT = os.path.join(BASE, "rekit")
if not os.path.isdir(REKIT):                       # وضع التطوير
    REKIT = os.path.abspath(os.path.join(BASE, "..", "rekit"))
sys.path.insert(0, REKIT)

RUNTIME = os.path.join(BASE, "_runtime")
WORK = os.path.join(BASE, "work")

#  pythonw.exe مش عنده كونسول → نوجّه المخرجات لملف بدل ما يرمي استثناء
if sys.stdout is None or sys.stderr is None:
    try:
        _lf = open(os.path.join(BASE, "rekit-gui.log"), "a", encoding="utf-8", buffering=1)
        if sys.stdout is None:
            sys.stdout = _lf
        if sys.stderr is None:
            sys.stderr = _lf
    except Exception:
        pass

IS_WIN = os.name == "nt"
CNW = 0x08000000 if IS_WIN else 0

import core.apk as apk_engine          # noqa: E402
import core.pe as pe_engine            # noqa: E402
import core.report as report_engine    # noqa: E402

VERSION = "1.1"
BUILD_TOOLS_VER = "35.0.0"

URL_JDK = ("https://api.adoptium.net/v3/binary/latest/17/ga/windows/x64/jdk/"
           "hotspot/normal/eclipse")
URL_BT = "https://dl.google.com/android/repository/build-tools_r35_windows.zip"
URL_APKTOOL_API = "https://api.github.com/repos/iBotPeaches/Apktool/releases/latest"
URL_APKTOOL_FALLBACK = ("https://github.com/iBotPeaches/Apktool/releases/download/"
                        "v2.11.1/apktool_2.11.1.jar")


# ----------------------------------------------------------------------
#  بيئة الأدوات
# ----------------------------------------------------------------------
def sdk_dir():
    return os.path.join(RUNTIME, "android-sdk")


def apply_env():
    """يظبط PATH / JAVA_HOME / ANDROID_HOME ليشاوروا على الأدوات المحمولة"""
    jdk = os.path.join(RUNTIME, "jdk")
    jbin = os.path.join(jdk, "bin")
    parts = []
    if os.path.isdir(jbin):
        os.environ["JAVA_HOME"] = jdk
        parts.append(jbin)
    bt = os.path.join(sdk_dir(), "build-tools")
    if os.path.isdir(bt):
        os.environ["ANDROID_HOME"] = sdk_dir()
        os.environ["ANDROID_SDK_ROOT"] = sdk_dir()
        for v in sorted(os.listdir(bt), reverse=True):
            p = os.path.join(bt, v)
            if os.path.isdir(p):
                parts.append(p)
                parts.append(os.path.join(p, "bin"))
    if parts:
        os.environ["PATH"] = os.pathsep.join(parts + [os.environ.get("PATH", "")])
    apk_engine.ANDROID_HOME = sdk_dir()


def tool_state():
    apply_env()
    apk = apk_engine.find_apktool()
    java = shutil.which("java")
    bt = {t: apk_engine.find_build_tools(t) for t in ("aapt2", "apksigner", "zipalign")}
    pefile_ok = True
    try:
        import pefile  # noqa: F401
    except Exception:
        pefile_ok = False
    can_decode = bool(apk) and bool(java)      # فك التغليف والفحص: apktool + java بس
    can_sign = bool(bt.get("apksigner"))       # التوقيع: apksigner
    missing = {
        "scan": [n for n, okv in (("apktool", bool(apk)), ("java", bool(java))) if not okv],
        "build": [n for n, okv in (("apktool", bool(apk)), ("java", bool(java))) if not okv],
        "sign": [] if can_sign else ["apksigner"],
    }
    return {
        "java": bool(java),
        "apktool": bool(apk) and bool(java),
        "buildtools": all(bt.values()),
        "pefile": pefile_ok,
        "frida": bool(shutil.which("frida")),
        #  كل عملية على قد الأدوات اللي بتستخدمها فعلاً
        "scan_ready": can_decode,
        "build_ready": can_decode,
        "sign_ready": can_sign,
        "apk_ready": can_decode and can_sign,
        "missing": missing,
        "paths": {
            "java": java or "",
            "apktool": " ".join(apk) if apk else "",
            "aapt2": bt.get("aapt2") or "",
            "apksigner": bt.get("apksigner") or "",
            "zipalign": bt.get("zipalign") or "",
        },
    }


# ----------------------------------------------------------------------
#  نظام المهام (Jobs)
# ----------------------------------------------------------------------
JOBS = {}
_JOBS_LOCK = threading.Lock()
_SEQ = [0]


def new_job(kind, fn, **kw):
    with _JOBS_LOCK:
        _SEQ[0] += 1
        jid = _SEQ[0]
        job = {
            "id": jid, "kind": kind, "status": "running",
            "log": [], "result": {}, "progress": None,
            "started": time.time(), "ended": None,
        }
        JOBS[jid] = job
        #  نمسح المهام القديمة عشان الذاكرة
        for k in [k for k in JOBS if JOBS[k]["ended"] and time.time() - JOBS[k]["ended"] > 3600]:
            JOBS.pop(k, None)

    def runner():
        try:
            fn(job, **kw)
            if job["status"] == "running":
                job["status"] = "done"
        except Exception as e:
            log(job, "خطأ: %s" % e, "bad")
            job["result"]["traceback"] = traceback.format_exc()[-4000:]
            job["status"] = "error"
        finally:
            job["progress"] = None
            job["ended"] = time.time()

    threading.Thread(target=runner, daemon=True).start()
    return jid


def log(job, msg, level="info"):
    if job is None:
        print(msg)
        return
    with _JOBS_LOCK:
        job["log"].append({"i": len(job["log"]), "level": level, "msg": str(msg)})
    try:
        print("[%s] %s" % (level, msg))
    except Exception:
        pass


def prog(job, label, pct=None, extra=""):
    if job is None:
        return
    job["progress"] = {"label": label, "pct": None if pct is None else round(pct, 1),
                       "extra": extra}


def _mb(n):
    return "%.1f MB" % (n / 1048576.0)


# ----------------------------------------------------------------------
#  تنزيل + فك ضغط
# ----------------------------------------------------------------------
def download(url, dest, job, label):
    import urllib.request
    os.makedirs(os.path.dirname(dest), exist_ok=True)
    tmp = dest + ".part"
    req = urllib.request.Request(url, headers={"User-Agent": "ReKit-GUI/%s" % VERSION})
    with urllib.request.urlopen(req, timeout=120) as r, open(tmp, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        got = 0
        t0 = time.time()
        last = 0.0
        while True:
            chunk = r.read(262144)
            if not chunk:
                break
            f.write(chunk)
            got += len(chunk)
            now = time.time()
            if now - last > 0.4:
                last = now
                sp = got / max(now - t0, 0.01) / 1048576.0
                prog(job, label,
                     (got * 100.0 / total) if total else None,
                     "%s / %s  ·  %.1f MB/s" % (_mb(got), _mb(total) if total else "?",
                                                 sp))
    os.replace(tmp, dest)
    log(job, "✔ نُزّل %s (%s)" % (label, _mb(os.path.getsize(dest))), "ok")


def extract_zip(src, dest, job):
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(src) as z:
        z.extractall(dest)
    log(job, "  فُك الضغط: %s" % os.path.basename(src), "dim")


def _single_subdir(path):
    items = [x for x in os.listdir(path) if not x.startswith("__MACOSX")]
    if len(items) == 1 and os.path.isdir(os.path.join(path, items[0])):
        return os.path.join(path, items[0])
    return path


def latest_apktool_url(job):
    try:
        import urllib.request
        req = urllib.request.Request(URL_APKTOOL_API,
                                     headers={"User-Agent": "ReKit-GUI"})
        data = json.load(urllib.request.urlopen(req, timeout=30))
        for a in data.get("assets", []):
            if a["name"].lower().endswith(".jar"):
                return a["browser_download_url"]
    except Exception as e:
        log(job, "  تعذّر جلب أحدث إصدار — هستخدم النسخة الثابتة (%s)" % e, "warn")
    return URL_APKTOOL_FALLBACK


def install_toolchain(job, what=("jdk", "apktool", "buildtools")):
    os.makedirs(RUNTIME, exist_ok=True)
    tmp = os.path.join(RUNTIME, "_dl")
    os.makedirs(tmp, exist_ok=True)

    if "jdk" in what:
        log(job, "▸ تحميل Java (JDK 17) — حوالي 190 ميجا، مرة واحدة بس", "step")
        z = os.path.join(tmp, "jdk.zip")
        if not (os.path.exists(z) and os.path.getsize(z) > 50 * 1048576):
            download(URL_JDK, z, job, "Java JDK 17")
        out = os.path.join(tmp, "jdk_x")
        shutil.rmtree(out, ignore_errors=True)
        extract_zip(z, out, job)
        real = _single_subdir(out)
        target = os.path.join(RUNTIME, "jdk")
        shutil.rmtree(target, ignore_errors=True)
        shutil.move(real, target)
        log(job, "✔ Java جاهز", "ok")

    if "buildtools" in what:
        log(job, "▸ تحميل Android build-tools — حوالي 60 ميجا", "step")
        z = os.path.join(tmp, "bt.zip")
        if not (os.path.exists(z) and os.path.getsize(z) > 20 * 1048576):
            download(URL_BT, z, job, "Android build-tools")
        out = os.path.join(tmp, "bt_x")
        shutil.rmtree(out, ignore_errors=True)
        extract_zip(z, out, job)
        real = _single_subdir(out)
        target = os.path.join(sdk_dir(), "build-tools", BUILD_TOOLS_VER)
        shutil.rmtree(target, ignore_errors=True)
        os.makedirs(os.path.dirname(target), exist_ok=True)
        shutil.move(real, target)
        log(job, "✔ build-tools جاهز (aapt2 / apksigner / zipalign)", "ok")

    if "apktool" in what:
        log(job, "▸ تحميل apktool — حوالي 25 ميجا", "step")
        url = latest_apktool_url(job)
        z = os.path.join(REKIT, "bin", "apktool.jar")
        download(url, z, job, "apktool.jar")
        log(job, "✔ apktool جاهز", "ok")

    shutil.rmtree(tmp, ignore_errors=True)
    st = tool_state()
    prog(job, "خلص", 100)
    if st["apk_ready"]:
        log(job, "🎉 كل أدوات الأندرويد جاهزة — تقدر تبدأ تشتغل", "ok")
    else:
        log(job, "فيه حاجة ناقصة — شوف تاب «تجهيز الأدوات»", "warn")
    return st


def install_frida(job):
    """pip + frida-tools جوه بايثون المحمول"""
    log(job, "▸ تجهيز pip…", "step")
    py = os.path.join(BASE, "_python", "python.exe")
    if not os.path.exists(py):
        py = sys.executable
    getpip = os.path.join(RUNTIME, "get-pip.py")
    download("https://bootstrap.pypa.io/get-pip.py", getpip, job, "get-pip.py")
    r = subprocess.run([py, getpip, "--no-warn-script-location", "--no-cache-dir"],
                       capture_output=True, creationflags=CNW)
    if r.returncode != 0:
        log(job, "تجهيز pip فشل: %s" % r.stderr.decode("utf-8", "replace")[-600:], "bad")
        return False
    log(job, "▸ تنزيل frida-tools…", "step")
    r = subprocess.run([py, "-m", "pip", "install", "-q", "--no-warn-script-location",
                        "frida-tools"],
                       capture_output=True, creationflags=CNW)
    okk = r.returncode == 0
    log(job, "✔ frida جاهز" if okk else
        "فشل: %s" % r.stderr.decode("utf-8", "replace")[-600:], "ok" if okk else "bad")
    return okk


# ----------------------------------------------------------------------
#  مهام العمل
# ----------------------------------------------------------------------
def job_doctor(job, **kw):
    log(job, "▸ فحص متطلبات التشغيل…", "step")
    for name, state, detail in apk_engine.doctor():
        if state == "OK":
            log(job, "✔ %-10s %s" % (name, detail), "ok")
        else:
            log(job, "✘ %-10s مش موجود — %s" % (name, detail), "bad")
    st = tool_state()
    log(job, "Java: %s" % ("موجود" if st["java"] else "ناقص"),
        "ok" if st["java"] else "bad")
    log(job, "build-tools: %s" % ("جاهز" if st["buildtools"] else "ناقص"),
        "ok" if st["buildtools"] else "bad")
    log(job, "تحليل PE: %s" % ("جاهز" if st["pefile"] else "ناقص"),
        "ok" if st["pefile"] else "bad")
    job["result"]["state"] = st
    return st


def _decode(job, apk_path):
    name = os.path.splitext(os.path.basename(apk_path))[0]
    work = os.path.join(WORK, "%s_%s" % (re.sub(r"[^\w\-]+", "_", name),
                                         time.strftime("%H%M%S")))
    decoded = os.path.join(work, "decoded")
    log(job, "▸ فك تغليف التطبيق (%.1f ميجا) — ممكن ياخد دقايق…"
        % (os.path.getsize(apk_path) / 1048576.0), "step")
    prog(job, "فك التغليف…")
    t0 = time.time()
    decoded, nores = apk_engine.decode(apk_path, decoded)
    log(job, "✔ اتفك في %.0f ثانية%s" % (time.time() - t0,
                                        "  (بدون موارد!)" if nores else ""), "ok")
    if nores:
        log(job, "! اتفك بدون resources — تعديل المانيفست مش هيشتغل", "warn")
    return work, decoded


def _require_tools(st, op, what, needs):
    """بوابة لكل عملية على قد الأدوات اللي بتستخدمها"""
    miss = (st.get("missing") or {}).get(op) or []
    if miss:
        raise RuntimeError("%s محتاج %s — ناقص: %s (روح تاب «تجهيز الأدوات»)"
                           % (what, needs, ", ".join(miss)))


def _reject_xapk(apk_path):
    if str(apk_path).lower().endswith(".xapk"):
        raise RuntimeError("ملف XAPK مش مدعوم — apktool بيفتح APK بس. "
                           "فكّ الـXAPK واختار ملف الـAPK اللي جواه")


def job_apk_scan(job, apk_path, **kw):
    if not os.path.exists(apk_path):
        raise RuntimeError("الملف مش موجود: %s" % apk_path)
    _reject_xapk(apk_path)
    st = tool_state()
    _require_tools(st, "scan", "فحص التطبيق", "apktool + Java")

    work, decoded = _decode(job, apk_path)

    log(job, "▸ فحص الكود وتحديد البوابة…", "step")
    prog(job, "الفحص…")
    t0 = time.time()
    scan = apk_engine.scan(decoded)
    log(job, "✔ الفحص خلص في %.0f ثانية" % (time.time() - t0), "ok")

    f = scan["findings"]
    log(job, "الحزمة: %s" % (scan["package"] or "—"), "info")
    log(job, "شاشة الإقلاع: %s" % (scan["launcher"] or "—"), "info")
    if f:
        log(job, "لقيت %d نقطة فتح ✔" % len(f), "ok")
        for i, x in enumerate(f[:60], 1):
            log(job, "  %2d) %s.%s  →  %s" % (
                i, x["class"].split("/")[-1], x["method"],
                {"true": "TRUE", "false": "FALSE", "value": "نجاح"}[x["kind"]]), "dim")
        if len(f) > 60:
            log(job, "  … و%d كمان" % (len(f) - 60), "dim")
    else:
        log(job, "مفيش أسماء بوابات معروفة في الكود — ده مش دليل إن التطبيق محمي", "warn")
        log(job, "غالبًا الأسماء متغيّرة (obfuscation) — جرّب تاب «سحب الذاكرة» أو hook", "warn")
    if scan["login_activities"]:
        log(job, "البوابة الخارجية (شاشات دخول): %s"
            % ", ".join(scan["login_activities"][:4]), "warn")

    report = os.path.join(work, "report.html")
    try:
        report_engine.apk_report(scan, apk_path, report)
        log(job, "تقرير HTML: %s" % report, "info")
    except Exception as e:
        log(job, "تعذّر توليد التقرير: %s" % e, "warn")
        report = ""

    job["result"].update({
        "workdir": work,
        "decoded": decoded,
        "report": report,
        "package": scan["package"],
        "launcher": scan["launcher"],
        "login_activities": scan["login_activities"][:10],
        "activities": len(scan["activities"]),
        "findings": [{
            "class": x["class"], "method": x["method"], "ret": x["ret"],
            "kind": x["kind"], "value": x.get("value"), "params": x["params"],
        } for x in f[:400]],
        "findings_total": len(f),
    })
    return job["result"]


def job_apk_build(job, apk_path, workdir=None, only=None, out_path=None,
                  license_tag="PRO", launcher=None, **kw):
    if not os.path.exists(apk_path):
        raise RuntimeError("الملف مش موجود: %s" % apk_path)
    _reject_xapk(apk_path)
    st = tool_state()
    _require_tools(st, "build", "إعادة البناء", "apktool + Java")
    _require_tools(st, "sign", "التوقيع", "apksigner من Android build-tools")

    if workdir and os.path.isdir(os.path.join(workdir, "decoded")):
        decoded = os.path.join(workdir, "decoded")
        log(job, "▸ هستخدم النسخة المفكوكة الموجودة", "step")
    else:
        workdir, decoded = _decode(job, apk_path)

    log(job, "▸ فحص سريع قبل التعديل…", "step")
    scan = apk_engine.scan(decoded)
    findings = scan["findings"]
    if not findings:
        raise RuntimeError("مفيش أسماء بوابات معروفة في الكود، فمفيش حاجة تتعدّل — "
                           "ده مش دليل إن التطبيق محمي، بس مفيش نقطة مسمّاة نعدّلها")

    only_set = None
    if only:
        only_set = {(x["class"], x["method"]) for x in findings
                    if x["method"] in set(only)}
        log(job, "▸ هعدّل %d ميثود مختارة" % len(only_set), "step")
    else:
        log(job, "▸ هعدّل كل النقاط (%d)" % len(findings), "step")

    applied = apk_engine.apply_patches(decoded, findings,
                                       license_tag=license_tag, only=only_set)
    for a in applied:
        log(job, "✔ %s() → %s" % (a["method"], a["kind"]), "ok")
    if not applied:
        log(job, "! مطبّقش أي تعديل", "warn")

    if launcher:
        if apk_engine.set_launcher(decoded, launcher):
            log(job, "✔ شاشة الإقلاع بقت: %s" % launcher, "ok")
        else:
            log(job, "✘ مش لاقي النشاط ده في المانيفست", "bad")

    log(job, "▸ إعادة البناء (ممكن تاخد دقايق)…", "step")
    prog(job, "إعادة البناء…")
    built = apk_engine.build(decoded, os.path.join(workdir, "unsigned.apk"))
    log(job, "✔ اتبنى: %s" % _mb(os.path.getsize(built)), "ok")

    if not out_path:
        base = os.path.splitext(os.path.basename(apk_path))[0]
        out_path = os.path.join(os.path.dirname(apk_path) or ".", base + "-rekit.apk")
    os.makedirs(os.path.dirname(os.path.abspath(out_path)) or ".", exist_ok=True)

    log(job, "▸ التوقيع…", "step")
    prog(job, "التوقيع…")
    ks = apk_engine.ensure_keystore(os.path.join(WORK, "rekit.keystore"))
    min_sdk = apk_engine.manifest_min_sdk(decoded)
    log(job, "minSdk من المانيفست: %s" % (min_sdk if min_sdk else "مش مكتوب"), "info")
    apk_engine.sign(built, out_path, ks, min_sdk=min_sdk)
    log(job, "✔ اتوقّع: %s" % out_path, "ok")

    good, vout = apk_engine.verify(out_path, min_sdk=min_sdk)
    job["result"].update({"output": out_path, "applied": len(applied),
                          "workdir": workdir, "size": os.path.getsize(out_path),
                          "verified": bool(good), "min_sdk": min_sdk})
    if not good:
        log(job, "✘ التوقيع اتعمل بس التحقق فشل — الملف ده مش جاهز للتسطيب", "bad")
        for line in (vout or "").splitlines()[:8]:
            log(job, "  " + line, "dim")
        return job["result"]
    log(job, "✔ التحقق نجح", "ok")
    log(job, "🎉 خلص — الملف جاهز للتسطيب", "ok")
    return job["result"]


def job_exe_scan(job, exe_path, **kw):
    if not os.path.exists(exe_path):
        raise RuntimeError("الملف مش موجود: %s" % exe_path)
    log(job, "▸ تحليل ملف ويندوز (%.1f ميجا)…"
        % (os.path.getsize(exe_path) / 1048576.0), "step")
    prog(job, "تحليل PE…")
    a = pe_engine.analyze(exe_path)
    for line in pe_engine.info_report(a).splitlines():
        log(job, line.rstrip(), "dim")

    log(job, "▸ استخراج سلاسل البوابة…", "step")
    gs = pe_engine.gate_strings(exe_path)
    if gs:
        log(job, "لقيت %d سلسلة بوابة:" % len(gs), "ok")
        for off, s in gs[:80]:
            log(job, "  %#010x  %s" % (off, s[:110]), "dim")
        if len(gs) > 80:
            log(job, "  … و%d كمان" % (len(gs) - 80), "dim")
    else:
        log(job, "مفيش سلاسل مقروءة — الملف مشفّر/مضغوط", "warn")

    outdir = os.path.join(WORK, "pe_" + re.sub(r"[^\w\-]+", "_",
                                               os.path.splitext(os.path.basename(exe_path))[0]))
    os.makedirs(outdir, exist_ok=True)
    report = os.path.join(outdir, "report.html")
    try:
        report_engine.pe_report(a, gs, report)
        log(job, "تقرير HTML: %s" % report, "info")
    except Exception as e:
        log(job, "تعذّر التقرير: %s" % e, "warn")
        report = ""

    job["result"].update({
        "report": report,
        "packed": bool(a.get("_packed")),
        "packers": a.get("packers") or [],
        "dotnet": bool(a.get("is_dotnet")),
        "arch": a.get("machine") or "",
        "strings": [{"off": off, "s": s} for off, s in gs[:200]],
    })
    return job["result"]


def job_exe_patch(job, exe_path, find, replace, occ=0, **kw):
    if not os.path.exists(exe_path):
        raise RuntimeError("الملف مش موجود")
    log(job, "▸ باتش بايتات: %s → %s" % (find, replace), "step")
    offs = pe_engine.patch_bytes(exe_path, find, replace, occurrence=int(occ or 0))
    if offs:
        for o in offs:
            log(job, "✔ اتعدّل عند %#x" % o, "ok")
        log(job, "نسخة احتياطية: %s.rekit.bak" % exe_path, "info")
    else:
        log(job, "✘ النمط مش موجود في الملف", "bad")
    job["result"]["patched"] = [hex(o) for o in offs]
    return job["result"]


def job_dump(job, target, mode="exe", outdir=None, **kw):
    frida = shutil.which("frida")
    if not frida:
        raise RuntimeError("frida مش منصّب — اضغط «تنزيل frida» في تاب تجهيز الأدوات")
    outdir = outdir or os.path.join(WORK, "dump_" + time.strftime("%H%M%S"))
    os.makedirs(outdir, exist_ok=True)
    script = os.path.join(REKIT, "hooks", "memdump.js")
    if not os.path.exists(script):
        raise RuntimeError("سكريبت السحب مش موجود")

    log(job, "▸ سحب الذاكرة — البرنامج لازم يفتح ويفضل شغال", "step")
    log(job, "المخرج: %s" % outdir, "info")
    prog(job, "سحب من الذاكرة… استنى 6 ثواني")
    env = dict(os.environ)
    env["REKIT_OUT"] = outdir
    if mode == "exe":
        cmd = [frida, "-f", target, "-l", script]
    else:
        cmd = [frida, "-U", "-f", target, "-l", script]
    p = subprocess.Popen(cmd, env=env, creationflags=CNW,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    for line in iter(p.stdout.readline, b""):
        t = line.decode("utf-8", "replace").rstrip()
        if t:
            log(job, t, "dim")
    p.wait()
    files = os.listdir(outdir)
    log(job, "✔ خلص — %d ملف في %s" % (len(files), outdir), "ok")
    job["result"].update({"outdir": outdir, "files": files[:50]})
    return job["result"]


# ----------------------------------------------------------------------
#  حوارات ويندوز (اختيار ملف/مجلد)
# ----------------------------------------------------------------------
def pick_dialog(mode="file", title="اختار ملف", filt="كل الملفات|*.*"):
    if not IS_WIN:
        return {"path": "", "error": "الحوار متاح على ويندوز بس"}
    if mode == "dir":
        body = "$dlg.SelectedPath"
        ctor = "FolderBrowserDialog"
        extra = "$dlg.Description = '%s'" % title
    else:
        body = "$dlg.FileName"
        ctor = "OpenFileDialog"
        extra = ("$dlg.Filter = '%s'\n$dlg.Title = '%s'"
                 % (filt.replace("'", "''"), title.replace("'", "''")))
    ps = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n"
        "Add-Type -AssemblyName System.Windows.Forms | Out-Null\n"
        "$dlg = New-Object System.Windows.Forms.%s\n"
        "%s\n"
        "if ($dlg.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output %s }\n"
    ) % (ctor, extra, body)
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-STA", "-Command", ps],
                           capture_output=True, creationflags=CNW, timeout=300)
        out = r.stdout.decode("utf-8", "replace").strip()
        return {"path": out}
    except Exception as e:
        return {"path": "", "error": str(e)}


def open_path(path, reveal=True):
    try:
        if not path:
            return False
        p = os.path.abspath(path)
        if IS_WIN:
            if os.path.isfile(p) and reveal:
                subprocess.Popen(["explorer", "/select,", p], creationflags=CNW)
            else:
                os.startfile(os.path.dirname(p) if os.path.isfile(p) else p)
        else:
            subprocess.Popen(["xdg-open", os.path.dirname(p) if os.path.isfile(p) else p])
        return True
    except Exception:
        return False


# ----------------------------------------------------------------------
#  HTTP
# ----------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "ReKitGUI/" + VERSION

    def log_message(self, *a):
        pass

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path in ("/", "/index.html"):
            p = os.path.join(BASE, "ui.html")
            if not os.path.exists(p):
                return self._send(500, "ui.html مش موجود", "text/plain; charset=utf-8")
            with open(p, "rb") as f:
                return self._send(200, f.read(), "text/html; charset=utf-8")
        if u.path == "/api/env":
            st = tool_state()
            return self._send(200, {
                "version": VERSION, "os": "windows" if IS_WIN else os.name,
                "base": BASE, "work": WORK, "tools": st,
                "default_out": os.path.join(os.path.expanduser("~"), "Desktop"),
            })
        if u.path == "/api/job":
            jid = int((q.get("id") or ["0"])[0])
            since = int((q.get("since") or ["0"])[0])
            job = JOBS.get(jid)
            if not job:
                return self._send(404, {"error": "مفيش مهمة بالرقم ده"})
            logs = job["log"][since:]
            return self._send(200, {
                "id": job["id"], "status": job["status"], "kind": job["kind"],
                "log": logs, "next": since + len(logs),
                "progress": job["progress"], "result": job["result"],
                "elapsed": round((job["ended"] or time.time()) - job["started"], 1),
            })
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        try:
            data = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            data = {}

        if u.path == "/api/job":
            kind = data.get("kind")
            params = data.get("params") or {}
            if kind == "apk_scan":
                jid = new_job(kind, job_apk_scan, apk_path=params.get("path", ""))
            elif kind == "apk_build":
                jid = new_job(kind, job_apk_build,
                              apk_path=params.get("path", ""),
                              workdir=params.get("workdir"),
                              only=params.get("only"),
                              out_path=params.get("out"),
                              license_tag=params.get("tag") or "PRO",
                              launcher=params.get("launcher") or None)
            elif kind == "exe_scan":
                jid = new_job(kind, job_exe_scan, exe_path=params.get("path", ""))
            elif kind == "exe_patch":
                jid = new_job(kind, job_exe_patch, exe_path=params.get("path", ""),
                              find=params.get("find", ""), replace=params.get("replace", ""),
                              occ=params.get("occ") or 0)
            elif kind == "dump":
                jid = new_job(kind, job_dump, target=params.get("target", ""),
                              mode=params.get("mode", "exe"),
                              outdir=params.get("outdir") or None)
            elif kind == "doctor":
                jid = new_job(kind, job_doctor)
            elif kind == "toolchain":
                jid = new_job(kind, install_toolchain,
                              what=tuple(params.get("what") or ("jdk", "apktool", "buildtools")))
            elif kind == "frida":
                jid = new_job(kind, install_frida)
            else:
                return self._send(400, {"error": "نوع مهمة غير معروف"})
            return self._send(200, {"id": jid})

        if u.path == "/api/pick":
            return self._send(200, pick_dialog(
                data.get("mode", "file"),
                data.get("title", "اختار ملف"),
                data.get("filter", "كل الملفات|*.*")))

        if u.path == "/api/open":
            return self._send(200, {"ok": open_path(data.get("path", ""))})

        if u.path == "/api/shutdown":
            self._send(200, {"ok": True})
            threading.Timer(0.4, lambda: os._exit(0)).start()
            return

        return self._send(404, {"error": "not found"})


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    apply_env()
    os.makedirs(WORK, exist_ok=True)
    try:
        sys.excepthook = lambda *a: (sys.stderr.write("".join(traceback.format_exception(*a)) + "\n")
                                     if sys.stderr else None)
    except Exception:
        pass
    port = free_port()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = "http://127.0.0.1:%d/" % port
    print("ReKit GUI %s → %s" % (VERSION, url))
    if "--no-browser" not in sys.argv:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
