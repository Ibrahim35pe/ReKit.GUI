# -*- coding: utf-8 -*-
"""
ReKit :: pe.py
محرك Windows PE (exe/dll): تحليل، كشف حمايات، استخراج سلاسل، باتش بايتات
"""

import hashlib
import math
import os
import re
import shutil
import struct
import time

try:
    import pefile
except ImportError:  # pragma: no cover
    pefile = None


# ----------------------------------------------------------------------
#  بصمات الحمايات / المغلفات
# ----------------------------------------------------------------------
PACKER_SIGS = [
    ("UPX", ["UPX0", "UPX1", "UPX2", ".upx"]),
    ("VMProtect", [".vmp0", ".vmp1", ".vmp2"]),
    ("Themida/WinLicense", [".themida", ".winlice", ".tmd", ".themida1"]),
    ("Enigma Protector", [".enigma1", ".enigma2"]),
    ("ASPack", [".aspack", ".adata"]),
    ("MPRESS", [".MPRESS1", ".MPRESS2"]),
    ("PECompact", ["PEC2", "PECompact2"]),
    ("Petite", [".petite"]),
    ("NSPack", [".nsp0", ".nsp1", ".nsp2"]),
    ("FSG", [".fsg"]),
    ("MEW", [".mew"]),
    ("Armadillo", [".text1", ".adata"]),
    ("NsPack/Anti", [".nsp"]),
    ("Obsidium", [".obsidium"]),
    ("Smart Assembly", ["SmartAssembly"]),
    ("ConfuserEx", ["ConfusedByAttribute", "ConfuserEx"]),
    ("Dotfuscator", ["DotfuscatorAttribute"]),
    ("Babel", ["BabelObfuscatorAttribute"]),
    ("Eazfuscator", ["Eazfuscator"]),
    ("PyInstaller", ["PYZ-00.pyz", "pyi-windows", "_MEIPASS"]),
    ("Electron", ["app.asar", "electron.asar"]),
    ("Inno Setup", ["Inno Setup", "innounp"]),
    ("NSIS", ["Nullsoft.NSIS", "NSIS Error"]),
    ("Go binary", ["Go build ID", "runtime.goexit"]),
    ("Rust binary", ["rustc/", "core::panicking"]),
]

# سلاسل بتدل على بوابة ترخيص
GATE_STR = [
    r"licen[cs]e", r"activaci[oó]n", r"activate", r"activar",
    r"trial", r"prueba", r"expired", r"expirado",
    r"subscribe", r"suscr[ií]bete", r"premium", r"unlock",
    r"hwid", r"machine\s*id", r"device\s*id", r"serial",
    r"sign\s*in", r"log\s*in", r"iniciar\s*sesi[oó]n",
    r"contrase[nñ]a", r"password", r"usuario", r"clave",
    r"الترخيص", r"تفعيل", r"كلمة\s*السر",
    r"api\.", r"https?://[^\s\"']+",
]
_GATE_RE = re.compile(b"|".join(p.encode() for p in GATE_STR), re.I)


def sha256(path, limit=None):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
            if limit and f.tell() > limit:
                break
    return h.hexdigest()


def entropy(data):
    if not data:
        return 0.0
    freq = [0] * 256
    for b in data:
        freq[b] += 1
    n = float(len(data))
    e = 0.0
    for c in freq:
        if c:
            p = c / n
            e -= p * math.log(p, 2)
    return e


def analyze(path):
    """تحليل شامل لملف PE"""
    out = {
        "path": os.path.abspath(path),
        "size": os.path.getsize(path),
        "sha256": sha256(path),
        "machine": None, "subsystem": None, "timestamp": None,
        "sections": [], "packers": [], "is_dotnet": False,
        "is_32": True, "entry": None, "imports": [], "import_count": 0,
        "tls_callbacks": 0, "signed": False, "signed_by": None,
        "version": {}, "high_entropy": [],
    }

    with open(path, "rb") as f:
        data = f.read()

    if not data.startswith(b"MZ"):
        out["error"] = "مش ملف PE (مفيش توقيع MZ)"
        return out

    # --- كشف السلاسل (حتى لو مش قادرين نحلل الهيدرز) ---
    out["packers"] = _detect_packers(data)

    if pefile is None:
        out["error"] = "pefile مش منصّب (pip install pefile)"
        return out

    try:
        pe = pefile.PE(path, fast_load=False)
    except Exception as e:
        out["error"] = "فشل تحليل PE: %s" % e
        return out

    try:
        MACHINE = {0x14c: "x86 (32-bit)", 0x8664: "x64", 0xaa64: "ARM64",
                   0x1c0: "ARM", 0x200: "IA64"}
        SUBSYS = {1: "NATIVE", 2: "GUI", 3: "CUI"}
        out["machine"] = MACHINE.get(pe.FILE_HEADER.Machine, hex(pe.FILE_HEADER.Machine))
        out["is_32"] = pe.FILE_HEADER.Machine == 0x14c
        out["subsystem"] = SUBSYS.get(pe.OPTIONAL_HEADER.Subsystem, pe.OPTIONAL_HEADER.Subsystem)
        out["timestamp"] = time.strftime("%Y-%m-%d %H:%M:%S",
                                         time.gmtime(pe.FILE_HEADER.TimeDateStamp))

        for s in pe.sections:
            name = s.Name.rstrip(b"\x00").decode("latin-1", "replace")
            raw = s.get_data()
            out["sections"].append({
                "name": name,
                "vaddr": hex(s.VirtualAddress),
                "rawsize": s.SizeOfRawData,
                "entropy": round(entropy(raw), 2),
                "md5": hashlib.md5(raw).hexdigest(),
            })
            if entropy(raw) > 7.2 and s.SizeOfRawData > 4096:
                out["high_entropy"].append(name)

        out["entry"] = hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint)

        # .NET
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_COM_DESCRIPTOR") and pe.DIRECTORY_ENTRY_COM_DESCRIPTOR:
                out["is_dotnet"] = True
        except Exception:
            pass

        # التوقيع الرقمي
        try:
            sec = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
            out["signed"] = sec.Size > 0
        except Exception:
            pass

        # TLS callbacks
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_TLS") and pe.DIRECTORY_ENTRY_TLS:
                out["tls_callbacks"] = 1
        except Exception:
            pass

        # imports
        try:
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    dll = entry.dll.decode("latin-1", "replace")
                    fns = []
                    for imp in entry.imports:
                        if imp.name:
                            fns.append(imp.name.decode("latin-1", "replace"))
                    out["imports"].append({"dll": dll, "functions": fns})
                    out["import_count"] += len(fns)
        except Exception:
            pass

        # معلومات النسخة
        try:
            if hasattr(pe, "FileInfo"):
                for fileinfo in pe.FileInfo:
                    for entry in fileinfo:
                        if hasattr(entry, "StringTable"):
                            for st in entry.StringTable:
                                for k, v in st.entries.items():
                                    kk = k.decode("utf-8", "replace")
                                    vv = v.decode("utf-8", "replace")
                                    if kk in ("ProductName", "FileDescription",
                                              "CompanyName", "FileVersion", "OriginalFilename"):
                                        out["version"][kk] = vv
        except Exception:
            pass
    finally:
        try:
            pe.close()
        except Exception:
            pass

    # حماية إضافية بالسِمانت
    try:
        with open(path, "rb") as f:
            head = f.read(1 << 22)  # أول 4MB
        for name, sigs in PACKER_SIGS:
            for sg in sigs:
                if sg.encode() in head and name not in out["packers"]:
                    out["packers"].append(name)
    except Exception:
        pass

    return out


def _detect_packers(data):
    found = []
    for name, sigs in PACKER_SIGS:
        for sg in sigs:
            if sg.encode("latin-1", "ignore") in data[:1 << 24]:
                found.append(name)
                break
    return found


def extract_strings(path, min_len=5, encoding="both", limit=200000):
    """استخراج السلاسل النصية مع الأوفست"""
    out = []
    with open(path, "rb") as f:
        data = f.read()
    if encoding in ("ascii", "both"):
        pat = re.compile(rb"[\x20-\x7e]{%d,}" % min_len)
        for m in pat.finditer(data):
            out.append((m.start(), m.group().decode("ascii", "replace")))
            if len(out) >= limit:
                break
    if encoding in ("utf16", "both"):
        pat = re.compile(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len)
        for m in pat.finditer(data):
            try:
                s = m.group().decode("utf-16-le", "replace")
            except Exception:
                continue
            out.append((m.start(), s))
            if len(out) >= limit:
                break
    return out


def gate_strings(path, only_gate=True):
    """السلاسل اللي ليها علاقة بالبوابة"""
    res = []
    seen = set()
    for off, s in extract_strings(path, min_len=4):
        if s in seen:
            continue
        if only_gate and not _GATE_RE.search(s.encode("latin-1", "ignore")):
            continue
        seen.add(s)
        res.append((off, s))
    return res


# ----------------------------------------------------------------------
#  باتش البايتات
# ----------------------------------------------------------------------
def _parse_hex(s):
    s = s.strip().replace(" ", "").replace("0x", "").replace("\\x", "")
    if s.upper() == "NOP" or s.upper() == "90":
        return b"\x90"
    return bytes.fromhex(s)


def patch_bytes(path, find_hex, replace_hex, occurrence=0, backup=True):
    """
    يستبدل بايتات. occurrence=0 يعني الكل، أو رقم (1-based) لأول/تاني تطابق.
    يرجّع list بالأوفستات المعدلة
    """
    find = _parse_hex(find_hex)
    repl = _parse_hex(replace_hex)
    if len(repl) != len(find):
        raise ValueError("الطول لازم يكون متساوي: find=%d bytes, replace=%d bytes"
                         % (len(find), len(repl)))

    with open(path, "rb") as f:
        data = bytearray(f.read())

    offsets = []
    start = 0
    n = 0
    while True:
        i = data.find(find, start)
        if i == -1:
            break
        n += 1
        if occurrence == 0 or n == occurrence:
            offsets.append(i)
            data[i:i + len(find)] = repl
            if occurrence and n == occurrence:
                break
        start = i + 1

    if offsets:
        if backup:
            bak = path + ".rekit.bak"
            if not os.path.exists(bak):
                shutil.copy2(path, bak)
        with open(path, "wb") as f:
            f.write(bytes(data))
    return offsets


JCC = {
    "je": "0F84", "jne": "0F85", "jz": "0F84", "jnz": "0F85",
    "jl": "0F8C", "jge": "0F8D", "jle": "0F8E", "jg": "0F8F",
    "jb": "0F82", "jae": "0F83", "jbe": "0F86", "ja": "0F87",
    "js": "0F88", "jns": "0F89", "jo": "0F80", "jno": "0F81",
    # قصيرة (2 بايت)
    "je8": "74", "jne8": "75", "jz8": "74", "jnz8": "75",
    "jl8": "7C", "jge8": "7D", "jle8": "7E", "jg8": "7F",
}


def patch_jcc(path, offset, jump="je", to="jmp", backup=True):
    """
    يقلب شرط (مثلاً je -> jmp) عشان يتخطى فحص.
    offset = أوفست الملف (ملفاتي)
    """
    src = JCC.get(jump.lower())
    if not src:
        raise ValueError("نوع القفزة مش مدعوم: %s" % jump)
    with open(path, "rb") as f:
        data = bytearray(f.read())
    b = bytes.fromhex(src)
    if data[offset:offset + len(b)] != b:
        raise ValueError("الموقع %#x مش فيه %s" % (offset, jump))
    if to.lower() == "jmp":
        new = b"\xe9" + data[offset + 2:offset + 6] if len(b) == 2 else b"\x90\xe9" + data[offset + 2:offset + 6]
    elif to.lower() == "nop":
        new = b"\x90" * len(b)
    else:
        new = bytes.fromhex(JCC[to.lower()])
    data[offset:offset + len(new)] = new
    if backup:
        bak = path + ".rekit.bak"
        if not os.path.exists(bak):
            shutil.copy2(path, bak)
    with open(path, "wb") as f:
        f.write(bytes(data))
    return True


def heuristic_pack(a):
    """
    كشف ذكي للحمايات المخصصة (مش UPX/VMProtect بالاسم).
    يرجّع list أسباب.
    """
    reasons = []
    if a.get("error") or not a.get("sections"):
        return reasons

    # 1) أسماء أقسام غير قياسية
    weird = []
    for s in a["sections"]:
        n = s["name"]
        if not n:
            continue
        if not re.match(r"^[\w.$~\-]{1,8}$", n):
            weird.append(n)
    if weird:
        reasons.append("أسماء أقسام مشفّرة/عشوائية: %s"
                       % ", ".join(repr(w) for w in weird[:3]))

    # 2) قسم واحد ضخم عالي الإنتروبي = عبوة مشفرة
    big = [s for s in a["sections"] if s["entropy"] >= 7.5 and s["rawsize"] > 4 << 20]
    if big:
        tot = sum(s["rawsize"] for s in big) / 1048576.0
        reasons.append("قسم مشفّر بحجم %.0f MB (إنتروبي %.2f) — الحِمل الحقيقي جوّاه"
                       % (tot, big[0]["entropy"]))

    # 3) دوال مستوردة قليلة جدًا بالنسبة للحجم
    if a["size"] > 20 << 20 and a["import_count"] < 60:
        reasons.append("دوال مستوردة %d فقط لملف %.0f MB (طبيعي 200+)"
                       % (a["import_count"], a["size"] / 1048576.0))

    # 4) نقطة دخول بره أي قسم
    try:
        ep = int(a["entry"], 16)
        inside = False
        for s in a["sections"]:
            va = int(s["vaddr"], 16)
            if va <= ep < va + max(s["rawsize"], 1):
                inside = True
                break
        if not inside and ep:
            reasons.append("نقطة الدخول %#x بره كل الأقسام" % ep)
    except Exception:
        pass

    # 5) نسبة الأقسام القابلة للتنفيذ (RWX)
    return reasons


def info_report(a):
    """تقرير نصي مرتب"""
    L = []
    add = L.append
    add("=" * 66)
    add("  ReKit :: تحليل ملف Windows")
    add("=" * 66)
    add("  الملف       : %s" % os.path.basename(a["path"]))
    add("  الحجم       : %.2f MB" % (a["size"] / 1048576.0))
    add("  SHA-256     : %s" % a["sha256"])
    if a.get("error"):
        add("  ⚠  %s" % a["error"])
        return "\n".join(L)
    add("  المعمارية   : %s" % a["machine"])
    add("  النوع       : %s%s" % (a["subsystem"],
                                  "  (.NET)" if a["is_dotnet"] else ""))
    add("  تاريخ البناء: %s" % a["timestamp"])
    add("  نقطة الدخول : %s" % a["entry"])
    add("  موقّع رقميًا: %s" % ("نعم" if a["signed"] else "لا"))
    if a["version"]:
        add("  معلومات     :")
        for k, v in a["version"].items():
            add("                %-16s %s" % (k + ":", v))
    add("")
    heur = heuristic_pack(a)
    add("  الحمايات (بالبصمة): %s" % (", ".join(a["packers"]) if a["packers"] else "—"))
    if heur:
        add("  🛡  الحمايات (استدلالي) — **ملف محمي**:")
        for r in heur:
            add("                • " + r)
        a["_packed"] = True
    else:
        add("  الحمايات (استدلالي): لا شيء — الكود مكشوف")
    if a["high_entropy"]:
        add("  أقسام مشفّرة/مضغوطة: %s" % ", ".join(a["high_entropy"]))
    add("  دوال مستوردة: %d" % a["import_count"])
    add("")
    add("  الأقسام:")
    add("  %-12s %-14s %-12s %s" % ("الاسم", "عنوان", "الحجم", "إنتروبي"))
    for s in a["sections"]:
        flag = " ⚠مشفر" if s["entropy"] > 7.2 and s["rawsize"] > 4096 else ""
        add("  %-12s %-14s %-12d %.2f%s" % (s["name"], s["vaddr"], s["rawsize"],
                                            s["entropy"], flag))
    return "\n".join(L)
