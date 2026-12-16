# -*- coding: utf-8 -*-
"""
ReKit :: smali.py
محلل ومُعدِّل أكواد smali (Dalvik bytecode assembly)

وظيفته:
  1) يفكك ملف smali لتعريفات الميثودز (اسم / باراميترز / نوع الرجوع / الجسم)
  2) يبني جسم بديل (stub) بيرجّع قيمة النجاح حسب نوع الرجوع
  3) يستبدل الجسم في الملف مع الحفاظ على كل حاجة تانية زي ما هي
"""

import re

METHOD_RE = re.compile(r"^([ \t]*)\.method\s+(.+?)\s*$")
END_RE = re.compile(r"^([ \t]*)\.end method\s*$")
# التوقيع: name(params)ret
SIG_RE = re.compile(r"([\w$<>\-]+)\s*\(([^)]*)\)\s*(\[*(?:[ZBSCIJFDV]|L[^;]+;))$")


class Method(object):
    __slots__ = ("name", "params", "ret", "mods", "sig", "start", "end",
                 "indent", "is_static", "is_abstract", "is_native", "has_body")

    def __repr__(self):
        return "<Method %s%s:%s>" % (self.name, self.params, self.ret)


def parse_methods(text):
    """يرجّع list من Method مع أرقام سطور البداية والنهاية (inclusive)"""
    lines = text.split("\n")
    out = []
    n = len(lines)
    i = 0
    while i < n:
        m = METHOD_RE.match(lines[i])
        if not m:
            i += 1
            continue
        indent, sig = m.group(1), m.group(2)
        start = i
        j = i + 1
        while j < n:
            em = END_RE.match(lines[j])
            if em:
                break
            j += 1
        if j >= n:
            break  # ملف مقطوع
        sm = SIG_RE.search(sig)
        obj = Method()
        obj.indent = indent
        obj.sig = sig
        obj.start = start
        obj.end = j
        if sm:
            obj.name = sm.group(1)
            obj.params = sm.group(2)
            obj.ret = sm.group(3)
        else:
            # مش قادرين نفهم التوقيع -> نتخطاه
            obj.name = ""
            obj.params = ""
            obj.ret = ""
        mods = sig[:len(sig) - len(sm.group(0))] if sm else sig
        obj.mods = mods
        obj.is_static = " static " in (mods + " ")
        obj.is_abstract = " abstract " in (mods + " ")
        obj.is_native = " native " in (mods + " ")
        body = lines[start + 1:j]
        obj.has_body = any(l.strip() and not l.strip().startswith(("#", ".annotation", ".param", ".line", ".local", ".prologue", ".source", ".registers", ".locals"))
                         for l in body)
        out.append(obj)
        i = j + 1
    return out


def _param_words(params: str) -> int:
    """عدد الـ registers اللي الباراميترز بتاخدها (wide = 2)"""
    if not params:
        return 0
    words = 0
    i = 0
    while i < len(params):
        c = params[i]
        if c == "[":
            i += 1
            continue
        if c == "L":
            # كامل للفاصلة
            semi = params.find(";", i)
            i = semi + 1 if semi != -1 else len(params)
            words += 1
            continue
        if c in "JD":
            words += 2
        else:
            words += 1
        i += 1
    return words


def build_stub(method, kind, value=None, license_tag="PRO"):
    """
    يبني جسم بديل بيرجّع النجاح.
    kind: 'true' | 'false' | 'value'
    يرجّع list[str] (سطور الجسم بين .method و .end method)
    """
    ind = method.indent + "    "
    ret = method.ret

    if not ret or method.is_abstract or method.is_native:
        return None

    def wrap(regs, body_lines):
        return ["%s.locals %d" % (method.indent, regs), ""] + \
               [ind + l if l else "" for l in body_lines]

    # ---------- void ----------
    if ret == "V":
        return [method.indent, "%sreturn-void" % ind]

    # ---------- boolean ----------
    if ret == "Z":
        v = "0x0" if kind == "false" else "0x1"
        return wrap(1, ["const/4 v0, %s" % v, "", "return v0"])

    # ---------- أرقام ----------
    if ret in ("I", "S", "B", "C"):
        if kind == "value" and isinstance(value, int):
            v = hex(value & 0xFFFFFFFF)
            return wrap(1, ["const v0, %s" % v, "", "return v0"])
        v = "0x0" if kind == "false" else "0x1"
        return wrap(1, ["const/4 v0, %s" % v, "", "return v0"])

    if ret == "J":
        return wrap(2, ["const-wide/16 v0, 0x1", "", "return-wide v0"])

    if ret == "F":
        return wrap(1, ["const/high16 v0, 0x3f800000", "", "return v0"])

    if ret == "D":
        return wrap(2, ["const-wide v0, 0x3ff0000000000000L", "", "return-wide v0"])

    # ---------- String ----------
    if ret == "Ljava/lang/String;":
        s = value if (kind == "value" and isinstance(value, str)) else license_tag
        s = s.replace('"', '\\"')
        return wrap(1, ['const-string v0, "%s"' % s, "", "return-object v0"])

    # ---------- أي أوبجكت تاني ----------
    if ret.startswith("L") or ret.startswith("["):
        return wrap(1, ["const/4 v0, 0x0", "", "return-object v0"])

    return None


def patch_text(text, targets, license_tag="PRO", dry=False):
    """
    targets: list[Method] (من parse_methods) المطلوب تعديلها
    يرجّع (new_text, applied_list)
    """
    if not targets:
        return text, []

    lines = text.split("\n")
    # نشتغل من الآخر للأول عشان الأرقام متزحلش
    targets = sorted(targets, key=lambda m: m.start, reverse=True)
    applied = []
    for m in targets:
        kind, value = m._kind_value if hasattr(m, "_kind_value") else (None, None)
        if kind is None:
            continue
        stub = build_stub(m, kind, value, license_tag)
        if stub is None:
            continue
        # بناء السطر الأول: .method <sig> + \n + الجسم + .end method
        new_block = [lines[m.start]] + stub + [m.indent + ".end method"]
        lines[m.start:m.end + 1] = new_block
        applied.append((m.name, m.sig, kind))
    return "\n".join(lines), applied


def method_body_lines(lines, m):
    return lines[m.start + 1:m.end]


def find_activity_classes(decoded_root, names):
    """يدور على كلاسات smali بالاسم المطلوب ويرجّع مسارات + أسماء كاملة"""
    import os
    hits = []
    for root, _dirs, files in os.walk(decoded_root):
        for f in files:
            if not f.endswith(".smali"):
                continue
            base = os.path.splitext(f)[0]      # ".smali" ستة حروف
            if base.lower() in names:
                rel = os.path.relpath(os.path.join(root, f), decoded_root)
                pkg = rel.replace(os.sep, "/")
                pkg = pkg[:pkg.rfind("/")] if "/" in pkg else ""
                full = "L" + (pkg + "/" + base if pkg else base) + ";"
                hits.append((os.path.join(root, f), full, base))
    return hits
