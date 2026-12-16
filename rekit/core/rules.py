# -*- coding: utf-8 -*-
"""
ReKit :: rules.py
قاعدة توقيعات البوابات (Gate Signature Database)

كل توقيع = اسم ميثود (method) بيتحكم في فتح التطبيق أو قفله.
المحرك بيدور على التعريفات دي جوه الـ smali / الـ IL / الـ PE strings.

الأنماط بتتطابق lowercase على اسم الميثود بعد شيل الأقواس.
"""

# ----------------------------------------------------------------------
# 1) ميثودز لازم ترجّع TRUE  (يعني: إنت مشترك / مفعّل / مسموح)
# ----------------------------------------------------------------------
FORCE_TRUE = [
    # --- ترخيص / تنشيط ---
    "islicensed", "islicensevalid", "islicenseactive", "haslicense",
    "hasvalidlicense", "checklicense", "verifylicense", "validatelicense",
    "isactivated", "isactivationvalid", "checkactivation", "verifyactivation",
    "isregistered", "checkregistration", "isregistrationvalid",
    # --- اشتراك / شراء ---
    "issubscribed", "issubscriptionvalid", "hassubscription",
    "hasvalidsubscription", "checksubscription", "verifysubscription",
    "ispurchased", "haspurchase", "ispurchasedvalid", "verifypurchase",
    "checkpurchase", "ispro", "ispremium", "isvip", "ispaid",
    "ispaidversion", "isfullversion", "isfull", "isunlocked",
    "ispremiumuser", "isprouser", "hasaccess", "canuse", "canaccess",
    # --- تسجيل دخول / مصادقة ---
    "isloggedin", "islogined", "islogin", "issignedin", "issigned",
    "isauthenticated", "isauthvalid", "checkauth", "verifyauth",
    "isuserloggedin", "isuserlogin", "isaccountvalid", "isuservalid",
    # --- صلاحيات ---
    "isallowed", "isauthorized", "isgranted", "ispermitted", "haspermission",
    "checkpermission", "hasrole", "isverified", "isverifieduser",
    # --- إسباني / برتغالي / عربي (تطبيقات لاتينية كتير) ---
    "estaactivado", "esvalido", "tienelicencia", "licenciavalida",
    "activado", "verificarlicencia", "comprobarlicencia", "espremium",
    "estapremium", "esusuariovalido", "tienepremium",
    "estaativo", "eativado", "licencavalida", "verificarlicenca",
    "ativado", "esubscrito",
    # --- عربي مترجم ---
    "mufa3al", "murakhkhas",
]

# ----------------------------------------------------------------------
# 2) ميثودز لازم ترجّع FALSE (يعني: مش منتهي / مش مقفول / مش محظور)
# ----------------------------------------------------------------------
FORCE_FALSE = [
    # --- انتهاء صلاحية ---
    "isexpired", "islicenseexpired", "issubscriptionexpired",
    "istrialexpired", "hasexpired", "isvalidityexpired", "isexpiredlicense",
    # --- نسخة تجريبية / تجربة منتهية ---
    "istrial", "istrialversion", "isdemo", "isdemoversion", "isfree",
    "isfreeversion", "isguest", "isguestuser", "isguestmode",
    # --- قفل / حظر ---
    "islocked", "isblocked", "isbanned", "isrevoked", "isdisabled",
    "issuspended", "isblacklisted", "isdenied", "isrestricted",
    # --- نقص الترخيص (لسه محتاج تفعيل) ---
    "needslicense", "requireslicense", "needsactivation", "requiresactivation",
    "needslogin", "requireslogin", "needsregistration", "requiresregistration",
    "needsupdate", "requiresupdate", "ismandatoryupdate",
    "isunlicensed", "isnotlicensed", "isnotactivated", "isnotregistered",
    # --- إعلانات (نقفلها) ---
    "showad", "shouldshowad", "showads", "shouldshowads", "isadenabled",
    "isadsenabled", "shoulddisplayad", "canShowAd".lower(), "isadfree",
    # --- إسباني / برتغالي ---
    "expirado", "estaexpirado", "licenciaexpirada", "establockeado",
    "necesitalicencia", "requierelicencia", "esprueba", "esdemo",
    "expirado2", "licencaexpirada", "bloqueado",
]

# ----------------------------------------------------------------------
# 3) Getters بترجّع قيم (نخليها "قيمة النجاح")
# ----------------------------------------------------------------------
# name -> value ; النوع بيتحدد من return type بتاع الميثود تلقائيًا
VALUE_RULES = {
    # عدّاد أيام/مرات
    "gettrialdaysleft": 9999,
    "gettrialdays": 9999,
    "getremainingdays": 9999,
    "getdaysleft": 9999,
    "getdaysremaining": 9999,
    "getremainingtrial": 9999,
    "getlicensestatus": 1,
    "getactivationstatus": 1,
    "getsubscriptionstatus": 1,
    "getuserstatus": 1,
    "getstatus": 1,
    "getlicensetype": "PRO",
    "getlicensename": "PRO",
    "getplantype": "PRO",
    "getsubscriptiontype": "PRO",
    "getusertype": "PRO",
    "getedition": "PRO",
    "getversiontype": "FULL",
    "getaccounttype": "PRO",
}

# ----------------------------------------------------------------------
# 4) أنماط سلاسل نصية بتدل على بوابة (للـ strings / manifest / resources)
# ----------------------------------------------------------------------
GATE_STRINGS = [
    r"licen[cs]e", r"activaci[oó]n", r"activate", r"activar", r"activa[cç][aã]o",
    r"trial", r"prueba", r"per[ií]odo de prueba",
    r"expired", r"expirado", r"expirad[oa]",
    r"subscribe", r"suscr[ií]bete", r"assinatura",
    r"premium", r"unlock", r"desbloquear", r"purchase", r"comprar",
    r"sign\s*in", r"log\s*in", r"iniciar sesi[oó]n", r"entrar",
    r"e-?mail", r"contrase[nñ]a", r"password", r"usuario",
    r"hwid", r"device\s*id", r"serial", r"clave de licencia",
    r"الترخيص", r"تفعيل", r"كلمة السر", r"اشتراك",
]

# ما نعتبره "ميثود تحقق" لو اسمه فيه الكلمات دي (فحص مرن إضافي)
LOOSE_HINTS = [
    "license", "licence", "licencia", "licenca", "activ", "premium",
    "subscri", "purchase", "trial", "unlock", "premium", "pro_", "is_pro",
    "logged", "signin", "login", "auth", "verify", "valid",
]

# ميثودز نتخطاها دايمًا (مش بوابات)
SKIP_NAMES = {
    "<init>", "<clinit>", "toString", "hashCode", "equals", "onCreate",
    "onResume", "onStart", "onDestroy", "onPause", "onClick", "onBind",
    "onCreateView", "getView", "onBindViewHolder", "onCreateViewHolder",
    "onReceive", "onActivityResult", "onRequestPermissionsResult",
}

# أنشطة/كلاسات شاشة الدخول (للـ manifest redirect)
LOGIN_CLASS_HINTS = [
    "login", "signin", "sign_in", "auth", "activation", "activate",
    "licen", "register", "splash", "welcome", "onboard", "intro",
]

# كلاسات غالبًا هي الوجهة الصح بعد تخطي البوابة
MAIN_CLASS_HINTS = [
    "main", "home", "dashboard", "mainscreen", "homeactivity", "mainview",
    "root", "index", "landing",
]


def norm(name: str) -> str:
    """تطبيع اسم الميثود للمطابقة"""
    n = name.strip()
    if n.startswith("L") and n.endswith(";"):
        n = n[1:-1].rsplit("/", 1)[-1]
    n = n.split("$")[-1] if "$" in n else n
    return n.replace("_", "").replace("-", "").lower()


def classify(name: str):
    """
    بيرجّع (kind, value) أو None
    kind ∈ {true, false, value}
    """
    n = norm(name)
    if not n or n in SKIP_NAMES:
        return None
    if n in (x.replace("_", "").lower() for x in FORCE_TRUE):
        return ("true", None)
    if n in (x.replace("_", "").lower() for x in FORCE_FALSE):
        return ("false", None)
    if n in VALUE_RULES:
        return ("value", VALUE_RULES[n])
    return None


# فهارس مُسرعة (تُبنى مرة واحدة)
_TRUE_SET = {x.replace("_", "").lower() for x in FORCE_TRUE}
_FALSE_SET = {x.replace("_", "").lower() for x in FORCE_FALSE}


def classify_fast(name: str):
    n = norm(name)
    if not n or n in SKIP_NAMES:
        return None
    if n in _TRUE_SET:
        return ("true", None)
    if n in _FALSE_SET:
        return ("false", None)
    v = VALUE_RULES.get(n)
    if v is not None:
        return ("value", v)
    return None


def loose_hit(name: str) -> bool:
    """فحص مرن: الاسم فيه كلمة من هينتس البوابة (للتقرير فقط، مش للباتش التلقائي)"""
    n = norm(name)
    return any(h.replace("_", "") in n for h in LOOSE_HINTS)
