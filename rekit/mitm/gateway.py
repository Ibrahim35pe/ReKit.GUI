# -*- coding: utf-8 -*-
"""
ReKit :: mitm/gateway.py
بوابة اعتراض الترافيك (mitmproxy addon)

وظيفتها:
  1) تسجّل كل ريكوست/ريسبونس في مجلد جلسة (عشان تعرف سيرفر اللايسنس بيكلّم مين وبيرد إيه)
  2) بتعدّل أي رد فيه مفاتيح ترخيص -> نجاح
  3) بتقدر ترد "نجاح" كامل على مسارات معيّنة (fake mode)

التشغيل:
  mitmdump -s gateway.py --set rekit_dir=work/mitm
  أو مع وضع التزوير:
  mitmdump -s gateway.py --set rekit_fake=1

بعدها في التطبيق: اضبط البروكسي 127.0.0.1:8080
وثبّت شهادة mitmproxy (http://mitm.it)
"""

import json
import os
import re
import time

from mitmproxy import ctx, http

GATE_KEY = re.compile(
    r"licen|activ|premium|subscri|purchase|trial|expire|unlock|valid|"
    r"auth|login|status|success|code|hwid|serial|device",
    re.I,
)

# مسارات نعتبرها "تحقق" لو الوضع التلقائي شغال
GATE_PATH = re.compile(
    r"licen|activ|premium|subscri|purchase|verify|check|auth|login|"
    r"validate|activate|register",
    re.I,
)

FAKE_OK = {
    "success": True,
    "status": 1,
    "code": 200,
    "valid": True,
    "licensed": True,
    "activated": True,
    "isPremium": True,
    "expired": False,
    "trial": False,
    "message": "OK",
    "license": "PRO-REKIT-2026",
    "expire_date": "2099-12-31",
    "days_left": 9999,
}


def _dir():
    d = ctx.options.rekit_dir or os.path.join(os.getcwd(), "work", "mitm")
    os.makedirs(d, exist_ok=True)
    return d


def _fake_on():
    return bool(int(ctx.options.rekit_fake or 0))


def _rewrite_json(obj, depth=0):
    """بيقلب أي قيمة سلبية لنجاح — مع الحفاظ على شكل الرد"""
    if depth > 10 or obj is None:
        return obj, False
    changed = False
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            v = obj[k]
            if isinstance(v, bool):
                if v is False and GATE_KEY.search(k):
                    obj[k] = True
                    changed = True
            elif isinstance(v, (int, float)) and not isinstance(v, bool):
                if v == 0 and GATE_KEY.search(k):
                    obj[k] = 1
                    changed = True
            elif isinstance(v, str):
                if GATE_KEY.search(k) and re.fullmatch(
                    r"(?i)(false|expired|trial|demo|none|null|0|invalid|unlicensed|no)", v
                ):
                    obj[k] = "PRO" if "type" in k.lower() else "true"
                    changed = True
            elif isinstance(v, (dict, list)):
                nv, ch = _rewrite_json(v, depth + 1)
                obj[k] = nv
                changed = changed or ch
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            nv, ch = _rewrite_json(v, depth + 1)
            obj[i] = nv
            changed = changed or ch
    return obj, changed


def _log_line(entry):
    path = os.path.join(_dir(), "session-%s.jsonl" % time.strftime("%Y%m%d"))
    try:
        with open(path, "a", encoding="utf-8") as f:
            f.write(json.dumps(entry, ensure_ascii=False) + "\n")
    except Exception:
        pass


def request(flow: http.HTTPFlow):
    _log_line({
        "t": time.time(),
        "dir": "->",
        "method": flow.request.method,
        "url": flow.request.pretty_url,
        "headers": dict(flow.request.headers),
    })
    ctx.log.info("[ReKit] -> %s %s" % (flow.request.method, flow.request.pretty_url))


def response(flow: http.HTTPFlow):
    url = flow.request.pretty_url
    body = flow.response.get_text(strict=False) or ""
    ctype = flow.response.headers.get("content-type", "")

    _log_line({
        "t": time.time(),
        "dir": "<-",
        "url": url,
        "status": flow.response.status_code,
        "ctype": ctype,
        "body": body[:200000],
    })

    # ---- 1) تزوير كامل ----
    if _fake_on() and GATE_PATH.search(url) and "json" in ctype.lower():
        fake = json.dumps(FAKE_OK)
        flow.response.set_text(fake)
        flow.response.status_code = 200
        ctx.log.warn("[ReKit] FAKE 200 -> %s" % url)
        return

    # ---- 2) تعديل الرد الحقيقي ----
    if not body or len(body) > 2_000_000:
        return

    stripped = body.lstrip()
    if stripped[:1] in ("{", "["):
        try:
            obj = json.loads(body)
        except Exception:
            return
        new, changed = _rewrite_json(obj)
        if changed:
            flow.response.set_text(json.dumps(new, ensure_ascii=False))
            ctx.log.warn("[ReKit] REWRITE -> %s" % url)
    elif GATE_KEY.search(body) and re.search(r"(?i)(false|expired|invalid|trial)", body):
        new = re.sub(r'(?i)("?)(valid|licensed|activated|premium)("?\s*[:=]\s*)false', r'\1\2\3true', body)
        new = re.sub(r"(?i)\bexpired\b", "ok", new)
        if new != body:
            flow.response.set_text(new)
            ctx.log.warn("[ReKit] REWRITE(text) -> %s" % url)


def load(loader):
    loader.add_option("rekit_dir", str, "", "مجلد حفظ الجلسات")
    loader.add_option("rekit_fake", int, 0, "1 = تزوير كامل لمسارات التحقق")
    ctx.log.info("[ReKit] Gateway محمّل. اضبط بروكسي الجهاز على 127.0.0.1:8080")


def done():
    ctx.log.info("[ReKit] خلصت. التقرير في: %s" % _dir())
