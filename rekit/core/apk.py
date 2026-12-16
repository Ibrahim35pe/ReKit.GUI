# -*- coding: utf-8 -*-
"""
ReKit :: apk.py
محرك أندرويد الكامل: فك التغليف -> الفحص -> التعديل -> إعادة البناء -> التوقيع
"""

import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
import xml.etree.ElementTree as ET

from . import rules, smali

ANDROID_HOME = os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or "/usr/lib/android-sdk"


# ======================================================================
#  أدوات مساعدة
# ======================================================================
def _which(*names):
    for n in names:
        p = shutil.which(n)
        if p:
            return p
    return None


IS_WIN = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000 if IS_WIN else 0


def _run(cmd, cwd=None, quiet=True, timeout=3600):
    """تشغيل أمر وإرجاع (rc, stdout+stderr)"""
    try:
        kw = {}
        if IS_WIN:
            # من غير نافذة سودا تطلع كل مرة
            kw["creationflags"] = CREATE_NO_WINDOW
        p = subprocess.run(cmd, cwd=cwd, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT, timeout=timeout, **kw)
        out = p.stdout.decode("utf-8", "replace")
        if not quiet:
            sys.stdout.write(out)
        return p.returncode, out
    except FileNotFoundError as e:
        return 127, "NOT_FOUND: %s" % e
    except subprocess.TimeoutExpired:
        return 124, "TIMEOUT"


def find_apktool():
    p = _which("apktool", "apktool.bat", "apktool.jar")
    if p:
        return [p]
    # جرّب عبر جافا
    jar = os.path.join(os.path.dirname(__file__), "..", "bin", "apktool.jar")
    jar = os.path.abspath(jar)
    if os.path.exists(jar):
        return [_which("java") or "java", "-jar", jar]
    return None


def find_build_tools(binname):
    """يدور على أداة في build-tools بأعلى إصدار"""
    direct = _which(binname)
    if direct:
        return direct
    bt = os.path.join(ANDROID_HOME, "build-tools")
    if os.path.isdir(bt):
        vers = sorted(os.listdir(bt), reverse=True)
        for v in vers:
            for cand in (binname, binname + ".bat", binname + ".exe"):
                p = os.path.join(bt, v, cand)
                if os.path.exists(p):
                    return p
    return None


def doctor():
    """يفحص إن كل المتطلبات موجودة"""
    rows = []
    apk = find_apktool()
    rows.append(("apktool", "OK" if apk else "MISSING", " ".join(apk) if apk else "نزّله من ibotpeaches/apktool"))
    for t in ("zipalign", "apksigner", "aapt2"):
        p = find_build_tools(t)
        rows.append((t, "OK" if p else "MISSING", p or "Android SDK build-tools"))
    java = _which("java")
    rows.append(("java", "OK" if java else "MISSING", java or "JDK 11+"))
    #  كل عملية ومالها — الفحص مش محتاج build-tools
    rows.append(("فحص APK", "OK" if (apk and java) else "MISSING", "محتاج apktool + java بس"))
    rows.append(("توقيع APK", "OK" if find_build_tools("apksigner") else "MISSING",
                 "محتاج apksigner من build-tools"))
    return rows


# ======================================================================
#  1) فك التغليف
# ======================================================================
def decode(apk_path, out_dir, force=True, no_res=False):
    """apktool d -> out_dir"""
    tool = find_apktool()
    if not tool:
        raise RuntimeError("apktool مش موجود. شغّل: rekit doctor")

    if force and os.path.isdir(out_dir):
        shutil.rmtree(out_dir, ignore_errors=True)
    os.makedirs(out_dir, exist_ok=True)

    cmd = list(tool) + ["d", "-f", "-o", out_dir]
    if no_res:
        cmd.append("-r")
    cmd.append(apk_path)
    rc, out = _run(cmd)
    if rc != 0:
        # محاولة تانية: بدون موارد (بعض التطبيقات بتحتاج موارد محمية)
        rc2, out2 = _run(list(tool) + ["d", "-f", "-r", "-o", out_dir, apk_path])
        if rc2 != 0:
            raise RuntimeError("فك التغليف فشل:\n%s\n---\n%s" % (out[-2000:], out2[-2000:]))
        return out_dir, True
    return out_dir, False


def smali_dirs(decoded):
    out = []
    for name in sorted(os.listdir(decoded)):
        p = os.path.join(decoded, name)
        if os.path.isdir(p) and name.startswith("smali"):
            out.append(p)
    return out


# ======================================================================
#  2) الفحص
# ======================================================================
def _candidate_files(decoded):
    """نستخدم grep لتضييق الملفات (أسرع بكتير من مشي بايثون على 100k ملف)"""
    dirs = smali_dirs(decoded)
    if not dirs:
        return []
    names = set()
    for x in list(rules.FORCE_TRUE) + list(rules.FORCE_FALSE) + list(rules.VALUE_RULES.keys()):
        if x and not x.startswith("<"):
            names.add(x)
    if not names:
        return []
    pat = r"\.method .*(" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + r")\("

    # grep مش موجود على ويندوز → نمشي بـ Python (نفس النتيجة)
    if not _which("grep"):
        return _py_scan_files(dirs, pat, [".smali"])

    files = []
    for d in dirs:
        rc, out = _run(["grep", "-rilE", pat, d], timeout=1800)
        if rc != 0 or not out.strip():
            # grep فشل لأي سبب → نكمّل بالطريقة اليدوية بدل ما نرجّع فاضي
            files.extend(_py_scan_files([d], pat, [".smali"]))
            continue
        files.extend(l for l in out.splitlines() if l.strip())
    return files


def _py_scan_files(dirs, pattern, exts=None, encoding="utf-8"):
    """بديل grep: يمشي على المجلدات ويرجّع الملفات اللي فيها مطابقة"""
    try:
        rx = re.compile(pattern, re.IGNORECASE)   # grep -i
    except re.error:
        rx = re.compile(re.escape(pattern), re.IGNORECASE)
    hits = []
    for d in dirs:
        for root, _dirs, names in os.walk(d):
            for fn in names:
                if exts and not any(fn.endswith(e) for e in exts):
                    continue
                p = os.path.join(root, fn)
                try:
                    with open(p, "r", encoding=encoding, errors="replace") as fh:
                        if rx.search(fh.read()):
                            hits.append(p)
                except Exception:
                    continue
    return hits


def _py_files_containing(dirs, needle, exts=(".smali",)):
    """بديل grep -rl: يرجّع الملفات اللي فيها النص"""
    hits = []
    for d in dirs:
        for root, _dirs, names in os.walk(d):
            for fn in names:
                if exts and not any(fn.endswith(e) for e in exts):
                    continue
                p = os.path.join(root, fn)
                try:
                    with open(p, "r", encoding="utf-8", errors="replace") as fh:
                        if needle in fh.read():
                            hits.append(p)
                except Exception:
                    continue
    return hits


def scan(decoded, loose=True):
    """
    يرجّع dict فيه:
      findings: [{file, class, method, ret, kind, value, line}]
      activities: [...]
      launcher: str
      manifest_login: [...]
    """
    findings = []
    files = _candidate_files(decoded)
    seen = set()

    for f in files:
        try:
            with open(f, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except Exception:
            continue
        rel = os.path.relpath(f, decoded)
        rel_norm = rel.replace(os.sep, "/")
        #  ".smali" ستة حروف — القص بـ7 كان بياكل أول حرف من اسم الكلاس
        cls = rel_norm[:-len(".smali")] if rel_norm.endswith(".smali") else rel_norm
        for m in smali.parse_methods(text):
            if not m.name:
                continue
            res = rules.classify_fast(m.name)
            if res is None:
                continue
            kind, value = res
            key = (cls, m.name, m.ret)
            if key in seen:
                continue
            seen.add(key)
            findings.append({
                "file": f, "rel": rel, "class": cls,
                "method": m.name, "ret": m.ret, "params": m.params,
                "kind": kind, "value": value,
                "static": m.is_static, "line": m.start + 1,
                "abstract": m.is_abstract, "native": m.is_native,
            })

    man = analyze_manifest(decoded)
    return {
        "findings": findings,
        "activities": man["activities"],
        "launcher": man["launcher"],
        "login_activities": man["login_activities"],
        "main_activities": man["main_activities"],
        "package": man["package"],
    }


# ======================================================================
#  3) تحليل المانيفست (البوابة الخارجية)
# ======================================================================
ANDROID_NS = "http://schemas.android.com/apk/res/android"
ET.register_namespace("android", ANDROID_NS)


def _manifest_path(decoded):
    return os.path.join(decoded, "AndroidManifest.xml")


def _load_manifest(decoded):
    path = _manifest_path(decoded)
    if not os.path.exists(path):
        return None, None
    try:
        tree = ET.parse(path)
        return tree, tree.getroot()
    except Exception:
        return None, None


def _attr(el, name):
    return el.get("{%s}%s" % (ANDROID_NS, name))


def _full_name(pkg, name):
    if not name:
        return ""
    if name.startswith("."):
        return pkg + name
    if name.startswith(pkg + "."):
        return name
    return name


def analyze_manifest(decoded):
    res = {"activities": [], "launcher": None, "login_activities": [],
           "main_activities": [], "package": None}
    tree, root = _load_manifest(decoded)
    if root is None:
        return res

    pkg = root.get("package") or ""
    res["package"] = pkg

    for el in root.iter():
        if el.tag not in ("activity", "activity-alias"):
            continue
        name = _attr(el, "name")
        if not name:
            continue
        full = _full_name(pkg, name)
        res["activities"].append(full)
        short = full.rsplit(".", 1)[-1].lower()
        #  شاشة الإقلاع = فلتر فيه MAIN + LAUNCHER مع بعض.
        #  فلتر فيه LAUNCHER لوحده (زي فلتر VIEW لشاشة داخلية) مش شاشة إقلاع.
        has_launcher = False
        for f in el.findall("intent-filter"):
            acts = [_attr(a, "name") for a in f.findall("action")]
            cats = [_attr(c, "name") for c in f.findall("category")]
            if ("android.intent.action.MAIN" in acts
                    and "android.intent.category.LAUNCHER" in cats):
                has_launcher = True
                break
        if has_launcher and not res["launcher"]:      # أول نشاط سليم هو الإقلاع
            res["launcher"] = full
        if any(h in short for h in rules.LOGIN_CLASS_HINTS):
            res["login_activities"].append(full)
        if any(h in short for h in rules.MAIN_CLASS_HINTS):
            res["main_activities"].append(full)
    return res


def manifest_min_sdk(decoded):
    """minSdkVersion للتطبيق — من المانيفست، أو من apktool.yml اللي apktool بينقلها له"""
    tree, root = _load_manifest(decoded)
    if root is not None:
        for el in root.iter():
            if el.tag != "uses-sdk":
                continue
            v = (_attr(el, "minSdkVersion") or "").strip()
            if v.isdigit():
                return int(v)
    #  apktool 2.9+ بيشيل uses-sdk من المانيفست ويحفظها في apktool.yml
    yml = os.path.join(decoded, "apktool.yml")
    if os.path.exists(yml):
        try:
            with open(yml, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    m = re.match(r"\s*minSdkVersion:\s*['\"]?(\d+)", line)
                    if m:
                        return int(m.group(1))
        except Exception:
            pass
    return None


# ======================================================================
#  4) التعديل
# ======================================================================
def apply_patches(decoded, findings, license_tag="PRO", only=None):
    """
    only: set من (class, method) لو عايزين نعدّل حاجات محددة
    يرجّع list بالتعديلات اللي اتعملت
    """
    by_file = {}
    for f in findings:
        if f.get("abstract") or f.get("native"):
            continue
        if only and (f["class"], f["method"]) not in only:
            continue
        by_file.setdefault(f["file"], []).append(f)

    applied = []
    for path, items in by_file.items():
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except Exception:
            continue
        ms = smali.parse_methods(text)
        idx = {}
        for m in ms:
            idx.setdefault((m.name, m.ret, m.params), m)

        lines = text.split("\n")
        done = []
        for it in items:
            key = (it["method"], it["ret"], it["params"])
            m = idx.get(key)
            if m is None:
                continue
            stub = smali.build_stub(m, it["kind"], it["value"], license_tag)
            if stub is None:
                continue
            done.append((m, stub, it))

        for m, stub, it in sorted(done, key=lambda x: x[0].start, reverse=True):
            new_block = [lines[m.start]] + stub + [m.indent + ".end method"]
            lines[m.start:m.end + 1] = new_block
            applied.append({"class": it["class"], "method": it["method"],
                            "ret": it["ret"], "kind": it["kind"]})

        if done:
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines))
    return applied


def _class_def_in(path):
    """بيرجّع الاسم الكامل L...; من سطر .class في ملف smali"""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            head = fh.read(6000)
    except Exception:
        return None
    for line in head.split("\n"):
        if line.startswith(".class"):
            m = re.search(r"(L[^\s;]+;)", line)
            if m:
                return m.group(1)
    return None


def _find_class_def(decoded, short):
    """يدور على تعريف الكلاس نفسه (.class) — مش على أي ذكر للاسم في كود"""
    for d in smali_dirs(decoded):
        for root, _dirs, files in os.walk(d):
            for fn in files:
                if not fn.endswith(".smali") or os.path.splitext(fn)[0] != short:
                    continue
                p = os.path.join(root, fn)
                desc = _class_def_in(p)
                if desc:
                    return p, desc
    return None, None


def redirect_class(decoded, old_short, new_short):
    """
    تحويل كلاس بشكل متّسق:
      • ملف الـsmali بيتغيّر اسمه (لو الكلاس الجديد مش موجود)
      • تعريف الكلاس (.class) وكل الإشارات L...; في كل ملفات الـsmali
      • أي ذكر بالاسم الكامل جوه string (ComponentName بالـreflection)
      • المانيفست: android:name / android:targetActivity
    يرجّع عدد الملفات اللي اتغيّرت.
    """
    old_name = old_short.rsplit(".", 1)[-1]
    new_name = new_short.rsplit(".", 1)[-1]
    if old_name == new_name:
        return 0

    def_file, old_desc = _find_class_def(decoded, old_name)
    if not old_desc:
        raise RuntimeError("مش لاقي تعريف الكلاس %s في الـsmali" % old_name)

    body = old_desc[1:-1]
    pkg = body.rsplit("/", 1)[0] if "/" in body else ""
    if "." in new_short:                       # الاسم الجديد جاي بحزمة كاملة
        new_pkg = new_short.rsplit(".", 1)[0].replace(".", "/")
    else:
        new_pkg = pkg
    new_desc = "L%s;" % ((new_pkg + "/" + new_name) if new_pkg else new_name)
    if new_desc == old_desc:
        return 0

    old_dotted = old_desc[1:-1].replace("/", ".")
    new_dotted = new_desc[1:-1].replace("/", ".")

    # لو الكلاس الجديد موجود أصلاً (الحالة الشائعة: البوابة → الشاشة الرئيسية)
    # يبقى مانعملش نسخة تانية بنفس الاسم، نعيد توجيه الإشارات بس.
    _ef, exist_desc = _find_class_def(decoded, new_name)
    target_exists = (exist_desc == new_desc)

    rx_desc = re.compile(re.escape(old_desc))
    _q = chr(34) + chr(39)          # علامة تنصيص مفردة أو مزدوجة
    rx_str = re.compile("([" + _q + "])" + re.escape(old_dotted) + "([" + _q + "])")

    n = 0
    for d in smali_dirs(decoded):
        for root, _dirs, files in os.walk(d):
            for fn in files:
                if not fn.endswith(".smali"):
                    continue
                f = os.path.join(root, fn)
                if target_exists:
                    # الكلاس القديم وكل الكلاسات المتولّدة جواه (inner / lambda)
                    # وحدة واحدة — منلمسهاش عشان تفضل متّسقة مع نفسها
                    own = _class_def_in(f) or ""
                    if own == old_desc or own.startswith(old_desc[:-1] + "$"):
                        continue
                try:
                    with open(f, "r", encoding="utf-8", errors="replace") as fh:
                        txt = fh.read()
                except Exception:
                    continue
                if old_desc not in txt and old_dotted not in txt:
                    continue
                new_txt = rx_desc.sub(new_desc, txt)
                new_txt = rx_str.sub(lambda m: m.group(1) + new_dotted + m.group(2), new_txt)
                if new_txt == txt:
                    continue
                with open(f, "w", encoding="utf-8") as fh:
                    fh.write(new_txt)
                n += 1

    if not target_exists and def_file:
        new_file = os.path.join(os.path.dirname(def_file), new_name + ".smali")
        if os.path.abspath(new_file) != os.path.abspath(def_file) and not os.path.exists(new_file):
            try:
                os.rename(def_file, new_file)
            except Exception:
                pass

    # المانيفست: أي إشارة للكلاس القديم (كامل / .Short / Short)
    tree, root_el = _load_manifest(decoded)
    if root_el is not None:
        changed = False
        for el in root_el.iter():
            for attr in ("name", "targetActivity"):
                v = _attr(el, attr)
                if not v:
                    continue
                if v == old_dotted:
                    newv = new_dotted
                elif v == "." + old_name:
                    newv = "." + new_name
                elif v == old_name:
                    newv = new_name
                else:
                    continue
                el.set("{%s}%s" % (ANDROID_NS, attr), newv)
                changed = True
        if changed:
            try:
                tree.write(_manifest_path(decoded), encoding="utf-8", xml_declaration=True)
                n += 1
            except Exception:
                pass
    return n


def set_launcher(decoded, target_activity):
    """
    يخلّي شاشة معيّنة هي اللي تفتح بدل بوابة الدخول.
    بيتعامل مع الأسماء الكاملة والمختصرة، و activity-alias كمان.
    """
    tree, root = _load_manifest(decoded)
    if root is None:
        return False

    pkg = root.get("package") or ""
    target = _full_name(pkg, target_activity)
    if "." not in target:                      # اسم مختصر زي MainActivity
        target = (pkg + "." + target) if pkg else target

    def is_target(el):
        return _full_name(pkg, _attr(el, "name") or "") == target

    # (أ) شيل فلتر الإقلاع من كل الأنشطة
    for el in root.iter():
        if el.tag not in ("activity", "activity-alias"):
            continue
        for f in list(el.findall("intent-filter")):
            cats = [_attr(c, "name") for c in f.findall("category")]
            if "android.intent.category.LAUNCHER" in cats:
                el.remove(f)

    # (ب) حدّد الهدف
    hit = None
    for el in root.iter():
        if el.tag in ("activity", "activity-alias") and is_target(el):
            hit = el
            break
    if hit is None:
        return False

    filt = ET.SubElement(hit, "intent-filter")
    act = ET.SubElement(filt, "action")
    act.set("{%s}name" % ANDROID_NS, "android.intent.action.MAIN")
    cat = ET.SubElement(filt, "category")
    cat.set("{%s}name" % ANDROID_NS, "android.intent.category.LAUNCHER")

    try:
        tree.write(_manifest_path(decoded), encoding="utf-8", xml_declaration=True)
    except Exception:
        return False
    return True


# ======================================================================
#  5) البناء + التوقيع
# ======================================================================
def ensure_keystore(path):
    if os.path.exists(path):
        return path
    keytool = _which("keytool")
    if not keytool:
        jh = os.environ.get("JAVA_HOME")
        if jh and os.path.exists(os.path.join(jh, "bin", "keytool")):
            keytool = os.path.join(jh, "bin", "keytool")
    if not keytool:
        raise RuntimeError("keytool مش موجود (محتاج JDK)")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    rc, out = _run([keytool, "-genkeypair", "-v", "-keystore", path,
                    "-alias", "rekit", "-keyalg", "RSA", "-keysize", "2048",
                    "-validity", "10000", "-storepass", "rekit123",
                    "-keypass", "rekit123",
                    "-dname", "CN=ReKit, OU=Dev, O=ReKit, L=Cairo, C=EG"])
    if rc != 0:
        raise RuntimeError("توليد المفتاح فشل: %s" % out[-500:])
    return path


def build(decoded, out_apk, jobs=None):
    tool = find_apktool()
    if not tool:
        raise RuntimeError("apktool مش موجود")
    out_apk = os.path.abspath(out_apk)
    os.makedirs(os.path.dirname(out_apk), exist_ok=True)
    if os.path.exists(out_apk):
        os.remove(out_apk)

    # aapt2 أنضف من aapt1 في بيئات كتير — نجرّبه الأول
    attempts = [
        list(tool) + ["b", "--use-aapt2", "-o", out_apk, decoded],
        list(tool) + ["b", "-o", out_apk, decoded],
    ]
    last = ""
    for cmd in attempts:
        rc, out = _run(cmd, timeout=7200)
        last = out
        if rc == 0 and os.path.exists(out_apk) and os.path.getsize(out_apk) > 0:
            return out_apk
        if os.path.exists(out_apk):
            try:
                os.remove(out_apk)
            except Exception:
                pass
    raise RuntimeError("البناء فشل:\n%s" % last[-3000:])


def sign(apk_in, apk_out, keystore, min_sdk=None):
    zipalign = find_build_tools("zipalign")
    apksigner = find_build_tools("apksigner")
    if not apksigner:
        raise RuntimeError("apksigner مش موجود (Android build-tools)")

    tmp = apk_in + ".aligned.apk"
    if zipalign:
        rc, out = _run([zipalign, "-p", "-f", "4", apk_in, tmp])
        if rc != 0:
            shutil.copy(apk_in, tmp)
    else:
        shutil.copy(apk_in, tmp)

    if os.path.exists(apk_out):
        os.remove(apk_out)
    cmd = [apksigner, "sign",
           "--ks", keystore,
           "--ks-pass", "pass:rekit123",
           "--key-pass", "pass:rekit123"]
    #  من غير --min-sdk-version، apksigner بيقرا minSdk من المانيفست بنفسه.
    #  لما كانت مثبّتة على 21 كان بيوقّع v1 بطريقة مش مدعومة على الأجهزة الأقدم،
    #  وبعدين verify بتاعه هو نفسه يرفض الناتج.
    if min_sdk:
        cmd += ["--min-sdk-version", str(min_sdk)]
    cmd += ["--out", apk_out, tmp]
    rc, out = _run(cmd)
    try:
        os.remove(tmp)
    except Exception:
        pass
    if rc != 0 or not os.path.exists(apk_out):
        raise RuntimeError("التوقيع فشل:\n%s" % out[-3000:])
    return apk_out


def verify(apk, min_sdk=None):
    apksigner = find_build_tools("apksigner")
    if not apksigner:
        return None, "apksigner مش موجود"
    cmd = [apksigner, "verify", "--verbose"]
    if min_sdk:                       # نتحقق بنفس minSdk اللي وقّعنا بيه
        cmd += ["--min-sdk-version", str(min_sdk)]
    cmd.append(apk)
    rc, out = _run(cmd)
    return rc == 0, out


def apk_info(apk_path):
    """معلومات سريعة عن الـAPK"""
    info = {"size": os.path.getsize(apk_path)}
    try:
        with zipfile.ZipFile(apk_path) as z:
            names = z.namelist()
            info["entries"] = len(names)
            info["dex"] = [n for n in names if n.endswith(".dex")]
            info["has_v1"] = any(n.startswith("META-INF/") and n.endswith((".RSA", ".DSA", ".EC")) for n in names)
    except Exception as e:
        info["error"] = str(e)
    return info
