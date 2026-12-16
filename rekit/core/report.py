# -*- coding: utf-8 -*-
"""
ReKit :: report.py
مولّد تقارير HTML (RTL عربي) — يشتغل أوفلاين
"""

import html
import os
import time

CSS = """
:root{--bg:#0b1020;--card:#141b33;--card2:#1b2444;--line:#25315c;
--txt:#e8ecff;--dim:#95a0c8;--ok:#2ee6a8;--warn:#ffc857;--bad:#ff5d73;--acc:#7c9cff}
*{box-sizing:border-box}
body{margin:0;background:linear-gradient(160deg,#080d1c,#0f1730 60%,#0b1020);
color:var(--txt);font-family:"Segoe UI",Tahoma,"Noto Naskh Arabic",sans-serif;
direction:rtl;padding:28px 18px;line-height:1.7}
.wrap{max-width:1100px;margin:auto}
h1{font-size:26px;margin:0 0 4px;background:linear-gradient(90deg,#7c9cff,#2ee6a8);
-webkit-background-clip:text;-webkit-text-fill-color:transparent}
.sub{color:var(--dim);font-size:13px;margin-bottom:22px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:24px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px 16px}
.kpi .v{font-size:24px;font-weight:700}
.kpi .l{font-size:12px;color:var(--dim);margin-top:2px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:18px 20px;margin-bottom:16px}
.card h2{font-size:16px;margin:0 0 12px;color:#c9d4ff;display:flex;align-items:center;gap:8px}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:9px 10px;text-align:right;border-bottom:1px solid var(--line)}
th{color:var(--dim);font-weight:600;font-size:12px;background:var(--card2)}
tr:hover td{background:#182148}
code{font-family:Consolas,monospace;background:#0d142c;padding:2px 6px;border-radius:6px;font-size:12px;color:#9ecbff;direction:ltr;display:inline-block}
.tag{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700}
.t-true{background:rgba(46,230,168,.15);color:var(--ok);border:1px solid rgba(46,230,168,.35)}
.t-false{background:rgba(255,93,115,.15);color:var(--bad);border:1px solid rgba(255,93,115,.35)}
.t-value{background:rgba(255,200,87,.15);color:var(--warn);border:1px solid rgba(255,200,87,.35)}
.mono{font-family:Consolas,monospace;direction:ltr;text-align:left;font-size:12px;color:#9ecbff}
.foot{text-align:center;color:var(--dim);font-size:12px;margin-top:26px}
.bar{height:8px;background:var(--card2);border-radius:8px;overflow:hidden;margin-top:6px}
.bar i{display:block;height:100%;background:linear-gradient(90deg,#7c9cff,#2ee6a8)}
"""


def esc(x):
    return html.escape(str(x), quote=True)


def apk_report(scan, apk_path, out_path=None):
    f = scan["findings"]
    acts = scan["activities"]
    launcher = scan["launcher"] or "—"
    login_acts = scan["login_activities"]
    pkg = scan["package"] or "—"

    rows = []
    for i, x in enumerate(f, 1):
        kind = x["kind"]
        cls = esc(x["class"].split("/")[-1])
        rows.append(
            "<tr><td>%d</td><td><code>%s</code></td>"
            "<td class='mono'>%s</td><td><code>%s</code></td>"
            "<td><span class='tag t-%s'>%s</span></td></tr>"
            % (i, cls, esc(x["method"]), esc(x["ret"]), kind,
               {"true": "يرجّع TRUE", "false": "يرجّع FALSE", "value": "قيمة نجاح"}[kind])
        )

    acts_rows = "".join(
        "<tr><td>%s</td><td>%s</td></tr>" % (esc(a), "🔑 شاشة دخول" if a in login_acts else "")
        for a in acts[:60]
    )

    body = """
<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>ReKit — تقرير الفحص</title><style>%s</style></head><body>
<div class="wrap">
<h1>ReKit — تقرير فحص البوابة</h1>
<div class="sub">%s &nbsp;•&nbsp; %s</div>

<div class="grid">
  <div class="kpi"><div class="v">%d</div><div class="l">ميثود تحقق مكتشَفة</div></div>
  <div class="kpi"><div class="v">%d</div><div class="l">أنشطة في المانيفست</div></div>
  <div class="kpi"><div class="v" style="font-size:16px">%s</div><div class="l">الحزمة</div></div>
  <div class="kpi"><div class="v" style="font-size:14px;direction:ltr;text-align:right">%s</div><div class="l">شاشة الإقلاع</div></div>
</div>

<div class="card">
  <h2>🧩 نقاط الفتح المكتشَفة</h2>
  <table><tr><th>#</th><th>الكلاس</th><th>الميثود</th><th>نوع الرجوع</th><th>الإجراء</th></tr>
  %s
  </table>
  %s
</div>

<div class="card">
  <h2>📱 أنشطة التطبيق (أول 60)</h2>
  <table><tr><th>النشاط</th><th>ملاحظة</th></tr>%s</table>
</div>

<div class="foot">اتولّد بواسطة ReKit • %s</div>
</div></body></html>
""" % (
        CSS, esc(os.path.basename(apk_path)), esc(pkg),
        len(f), len(acts), esc(pkg.split(".")[-1] if pkg != "—" else "—"),
        esc(launcher),
        "".join(rows) or "<tr><td colspan='5'>مفيش أسماء بوابات معروفة في الكود — ده مش دليل إن التطبيق محمي. جرّب الوضع الديناميكي (hook)</td></tr>",
        ("<p style='color:#95a0c8;font-size:13px'>شاشات الدخول المرشّحة: "
         + " ، ".join("<code>%s</code>" % esc(x) for x in login_acts) + "</p>") if login_acts else "",
        acts_rows or "<tr><td colspan='2'>—</td></tr>",
        time.strftime("%Y-%m-%d %H:%M"),
    )

    if out_path:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(body)
    return body


def pe_report(info, strings, out_path=None):
    secs = "".join(
        "<tr><td><code>%s</code></td><td class='mono'>%s</td><td>%d</td><td>%.2f%s</td></tr>"
        % (esc(s["name"]), esc(s["vaddr"]), s["rawsize"], s["entropy"],
           " ⚠" if s["entropy"] > 7.2 and s["rawsize"] > 4096 else "")
        for s in info.get("sections", [])
    )
    srows = "".join("<tr><td class='mono'>%#x</td><td class='mono'>%s</td></tr>"
                    % (o, esc(t)) for o, t in (strings or [])[:400])
    body = """
<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8">
<title>ReKit — تحليل Windows</title><style>%s</style></head><body>
<div class="wrap">
<h1>ReKit — تحليل ملف Windows</h1>
<div class="sub">%s &nbsp;•&nbsp; %.2f MB</div>
<div class="grid">
  <div class="kpi"><div class="v" style="font-size:15px">%s</div><div class="l">المعمارية</div></div>
  <div class="kpi"><div class="v" style="font-size:15px">%s</div><div class="l">النوع</div></div>
  <div class="kpi"><div class="v" style="font-size:15px">%s</div><div class="l">الحماية</div></div>
  <div class="kpi"><div class="v">%d</div><div class="l">دوال مستوردة</div></div>
</div>
<div class="card"><h2>🧱 الأقسام</h2>
<table><tr><th>الاسم</th><th>العنوان</th><th>الحجم</th><th>إنتروبي</th></tr>%s</table></div>
<div class="card"><h2>🔎 سلاسل البوابة</h2>
<table><tr><th>الأوفست</th><th>النص</th></tr>%s</table></div>
<div class="foot">ReKit • %s</div></div></body></html>
""" % (CSS, esc(os.path.basename(info["path"])), info["size"] / 1048576.0,
       esc(info.get("machine") or "—"),
       esc((info.get("subsystem") or "—") + (" (.NET)" if info.get("is_dotnet") else "")),
       esc(", ".join(info.get("packers") or []) or "مكشوف"),
       info.get("import_count", 0), secs or "<tr><td colspan=4>—</td></tr>",
       srows or "<tr><td colspan=2>—</td></tr>", time.strftime("%Y-%m-%d %H:%M"))
    if out_path:
        os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
        with open(out_path, "w", encoding="utf-8") as fh:
            fh.write(body)
    return body
