/*
 * ReKit :: hooks/android.js
 * ---------------------------------------------------------------
 * بايباس شامل للبوابات (لوجين / لايسنس / اشتراك) وقت التشغيل.
 *
 * التشغيل:
 *   frida -U -f com.target.app -l android.js --no-pause
 *   frida -U -n "App Name" -l android.js
 *
 * بيتعامل مع:
 *   - ميثودز التحقق (isLicensed / isPremium / isLoggedIn ...)
 *   - SharedPreferences (مفاتيح الترخيص)
 *   - ردود الشبكة (JSON / نص فيه valid:false)
 *   - تثبيت الشهادة SSL Pinning
 *   - كشف الروت / كشف التوقيع
 *
 * ملاحظة: بيطبع تقرير لكل حاجة بيعملها عشان تعرف بالظبط إيه اللي اتحقن.
 * ---------------------------------------------------------------
 */

'use strict';

var CONFIG = {
  forceTrue: [
    'isLicensed', 'isLicenseValid', 'isLicenseActive', 'hasLicense', 'hasValidLicense',
    'checkLicense', 'verifyLicense', 'validateLicense',
    'isActivated', 'isActivationValid', 'checkActivation', 'verifyActivation',
    'isRegistered', 'checkRegistration', 'isRegistrationValid',
    'isSubscribed', 'isSubscriptionValid', 'hasSubscription', 'hasValidSubscription',
    'checkSubscription', 'verifySubscription',
    'isPurchased', 'hasPurchase', 'isPurchasedValid', 'verifyPurchase', 'checkPurchase',
    'isPro', 'isPremium', 'isVip', 'isPaid', 'isPaidVersion', 'isFullVersion',
    'isFull', 'isUnlocked', 'isPremiumUser', 'isProUser',
    'hasAccess', 'canUse', 'canAccess',
    'isLoggedIn', 'isLogined', 'isLogin', 'isSignedIn', 'isSigned',
    'isAuthenticated', 'isAuthValid', 'checkAuth', 'verifyAuth',
    'isUserLoggedIn', 'isUserLogin', 'isAccountValid', 'isUserValid',
    'isAllowed', 'isAuthorized', 'isGranted', 'isPermitted', 'hasPermission',
    'checkPermission', 'hasRole', 'isVerified', 'isVerifiedUser',
    'estaActivado', 'esValido', 'tieneLicencia', 'licenciaValida', 'activado',
    'verificarLicencia', 'comprobarLicencia', 'esPremium', 'estaPremium',
    'esUsuarioValido', 'tienePremium', 'estaAtivo', 'ativado',
    'licencaValida', 'verificarLicenca', 'eSubscrito'
  ],
  forceFalse: [
    'isExpired', 'isLicenseExpired', 'isSubscriptionExpired', 'isTrialExpired',
    'hasExpired', 'isValidityExpired',
    'isTrial', 'isTrialVersion', 'isDemo', 'isDemoVersion', 'isFree',
    'isFreeVersion', 'isGuest', 'isGuestUser', 'isGuestMode',
    'isLocked', 'isBlocked', 'isBanned', 'isRevoked', 'isDisabled',
    'isSuspended', 'isBlacklisted', 'isDenied', 'isRestricted',
    'needsLicense', 'requiresLicense', 'needsActivation', 'requiresActivation',
    'needsLogin', 'requiresLogin', 'needsRegistration', 'requiresRegistration',
    'needsUpdate', 'requiresUpdate', 'isMandatoryUpdate',
    'isUnlicensed', 'isNotLicensed', 'isNotActivated', 'isNotRegistered',
    'showAd', 'shouldShowAd', 'showAds', 'shouldShowAds', 'isAdEnabled',
    'isAdsEnabled', 'shouldDisplayAd', 'isAdFree',
    'expirado', 'estaExpirado', 'licenciaExpirada', 'estaBlockeado',
    'necesitaLicencia', 'requiereLicencia', 'esPrueba', 'esDemo',
    'licencaExpirada', 'bloqueado'
  ],
  valueGetters: {
    getTrialDaysLeft: 9999, getTrialDays: 9999, getRemainingDays: 9999,
    getDaysLeft: 9999, getDaysRemaining: 9999, getRemainingTrial: 9999,
    getLicenseStatus: 1, getActivationStatus: 1, getSubscriptionStatus: 1,
    getUserStatus: 1, getStatus: 1,
    getLicenseType: 'PRO', getLicenseName: 'PRO', getPlanType: 'PRO',
    getSubscriptionType: 'PRO', getUserType: 'PRO', getEdition: 'PRO',
    getVersionType: 'FULL', getAccountType: 'PRO'
  },
  spKeyRegex: /licen|activ|premium|pro_|paid|subscri|trial|unlock|verified|auth|login|vip|full|purchase/i,
  // نطاقات نركّز عليها لو أردنا (فاضي = كل الكلاسات)
  scopePackages: [],
  verbose: true
};

/* ================= أدوات ================= */
function log(msg) {
  if (CONFIG.verbose) console.log('[ReKit] ' + msg);
}

var _trueSet = {}, _falseSet = {};
CONFIG.forceTrue.forEach(function (n) { _trueSet[n.toLowerCase()] = true; });
CONFIG.forceFalse.forEach(function (n) { _falseSet[n.toLowerCase()] = true; });
var _valMap = {};
Object.keys(CONFIG.valueGetters).forEach(function (k) {
  _valMap[k.toLowerCase()] = CONFIG.valueGetters[k];
});

function classify(fn) {
  var l = fn.toLowerCase();
  if (_trueSet[l]) return { kind: 'true' };
  if (_falseSet[l]) return { kind: 'false' };
  if (Object.prototype.hasOwnProperty.call(_valMap, l)) return { kind: 'value', value: _valMap[l] };
  return null;
}

function valueFor(typeName, rule) {
  if (rule.kind === 'value') {
    if (typeName === 'java.lang.String') return String(rule.value);
    return rule.value;
  }
  var b = rule.kind === 'true';
  switch (typeName) {
    case 'boolean': return b;
    case 'int': case 'short': case 'byte': case 'char': return b ? 1 : 0;
    case 'long': return Java.use('java.lang.Long').$new(b ? 1 : 0);
    case 'float': return b ? 1.0 : 0.0;
    case 'double': return b ? 1.0 : 0.0;
    case 'void': return;
    default: return null;
  }
}

function inScope(name) {
  if (!CONFIG.scopePackages.length) return true;
  for (var i = 0; i < CONFIG.scopePackages.length; i++) {
    if (name.indexOf(CONFIG.scopePackages[i]) === 0) return true;
  }
  return false;
}

/* ================= 1) حقن ميثودز البوابة ================= */
var hookedCount = 0;
var hookedSeen = {};

function hookClass(C, name) {
  var methods;
  try {
    methods = C.class.getDeclaredMethods();
  } catch (e) {
    return;
  }
  var names = {};
  for (var i = 0; i < methods.length; i++) {
    try { names[methods[i].getName()] = true; } catch (e) {}
  }
  Object.keys(names).forEach(function (fn) {
    var rule = classify(fn);
    if (!rule) return;
    var key = name + '#' + fn;
    if (hookedSeen[key]) return;
    hookedSeen[key] = true;

    var ovs;
    try { ovs = C[fn].overloads; } catch (e) { return; }
    for (var j = 0; j < ovs.length; j++) {
      (function (ov) {
        try {
          var rt = ov.returnType.typeName;
          ov.implementation = function () {
            var v = valueFor(rt, rule);
            log('HOOK ' + name + '.' + fn + '() -> ' +
                (rule.kind === 'value' ? rule.value : rule.kind));
            return v;
          };
          hookedCount++;
        } catch (e) {
          // بعض الميثودز abstract/native — نتخطاها
        }
      })(ovs[j]);
    }
  });
}

function hookAllLoaded() {
  var classes;
  try {
    classes = Java.enumerateLoadedClassesSync();
  } catch (e) {
    log('مش قادر أعدّد الكلاسات: ' + e);
    return;
  }
  var n = 0;
  classes.forEach(function (name) {
    if (!inScope(name)) return;
    if (name.indexOf('[') === 0) return;
    try {
      var C = Java.use(name);
      hookClass(C, name);
      n++;
    } catch (e) {}
  });
  log('اتفحص ' + n + ' كلاس، اتحقن ' + hookedCount + ' ميثود.');
}

/* ================= 2) SharedPreferences ================= */
function hookPrefs() {
  try {
    var SP = Java.use('android.app.SharedPreferencesImpl');
    ['getBoolean', 'getInt', 'getLong', 'getString', 'getFloat'].forEach(function (fn) {
      try {
        SP[fn].overloads.forEach(function (ov) {
          ov.implementation = function () {
            var key = arguments[0];
            var orig = ov.call(this, ...arguments);
            if (typeof key === 'string' && CONFIG.spKeyRegex.test(key)) {
              var t = ov.returnType.typeName;
              var forced;
              if (t === 'boolean') forced = true;
              else if (t === 'int' || t === 'long') forced = 9999;
              else if (t === 'float') forced = 9999.0;
              else forced = 'PRO';
              log('PREFS ' + fn + '("' + key + '") -> ' + forced);
              return forced;
            }
            return orig;
          };
        });
      } catch (e) {}
    });
    log('SharedPreferences متحقّنة.');
  } catch (e) {
    log('SharedPreferences مش متاحة: ' + e);
  }
}

/* ================= 3) حقن ردود الشبكة ================= */
function hookNetwork() {
  // OkHttp3
  try {
    var ResponseBody = Java.use('okhttp3.ResponseBody');
    var Buffer = Java.use('okio.Buffer');
    ResponseBody.string.overloads.forEach(function (ov) {
      ov.implementation = function () {
        var s = ov.call(this);
        return rewriteBody(s);
      };
    });
    log('OkHttp3 متحقن.');
  } catch (e) {}

  // HttpURLConnection / InputStream بسيط
  try {
    var HttpURLConnection = Java.use('java.net.HttpURLConnection');
    log('HttpURLConnection موجود.');
  } catch (e) {}

  // Gson / JSONObject — نعدّل القيم
  try {
    var JSONObject = Java.use('org.json.JSONObject');
    var origGetBoolean = JSONObject.getBoolean.overload('java.lang.String');
    origGetBoolean.implementation = function (k) {
      var v = origGetBoolean.call(this, k);
      if (CONFIG.spKeyRegex.test(k)) {
        log('JSON.getBoolean("' + k + '") -> true');
        return true;
      }
      return v;
    };
  } catch (e) {}
}

function rewriteBody(s) {
  if (typeof s !== 'string' || s.length > 200000) return s;
  if (!/[\[{]/.test(s)) return s;
  try {
    var obj = JSON.parse(s);
    var changed = false;
    var re = /licen|activ|premium|valid|subscri|trial|expired|auth|status|success|ok|code/i;

    function walk(o, depth) {
      if (!o || typeof o !== 'object' || depth > 8) return;
      Object.keys(o).forEach(function (k) {
        var v = o[k];
        if (typeof v === 'boolean' && re.test(k)) {
          if (v === false) { o[k] = true; changed = true; }
        } else if (typeof v === 'number' && re.test(k)) {
          if (v === 0) { o[k] = 1; changed = true; }
        } else if (typeof v === 'string') {
          if (/^(false|expired|trial|demo|none|null|0)$/i.test(v) && re.test(k)) {
            o[k] = k.toLowerCase().indexOf('type') >= 0 ? 'PRO' : 'true';
            changed = true;
          }
        } else if (v && typeof v === 'object') {
          walk(v, depth + 1);
        }
      });
    }
    walk(obj, 0);
    if (changed) {
      log('تم تعديل رد شبكة.');
      return JSON.stringify(obj);
    }
  } catch (e) {}
  return s;
}

/* ================= 4) تثبيت الشهادة ================= */
function bypassSsl() {
  try {
    var TrustManagerImpl = Java.use('com.android.org.conscrypt.TrustManagerImpl');
    TrustManagerImpl.verifyChain.overloads.forEach(function (ov) {
      ov.implementation = function () {
        log('SSL Pinning اتخطّى (conscrypt)');
        return arguments[0];
      };
    });
  } catch (e) {}

  try {
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustAll = Java.registerClass({
      name: 'rekit.TrustAll',
      implements: [X509TrustManager],
      methods: {
        checkClientTrusted: function () {},
        checkServerTrusted: function () {},
        getAcceptedIssuers: function () { return []; }
      }
    });
    var ctx = SSLContext.getInstance('TLS');
    ctx.init(null, [TrustAll.$new()], null);
    SSLContext.init.overload(
      '[Ljavax.net.ssl.KeyManager;',
      '[Ljavax.net.ssl.TrustManager;',
      'java.security.SecureRandom'
    ).implementation = function (km, tm, sr) {
      log('SSLContext.init -> TrustAll');
      return this.init(km, [TrustAll.$new()], sr);
    };
  } catch (e) {}

  // OkHttp CertificatePinner
  try {
    var CP = Java.use('okhttp3.CertificatePinner');
    CP.check.overloads.forEach(function (ov) {
      ov.implementation = function () { return; };
    });
  } catch (e) {}
  log('تخطّي SSL جاهز.');
}

/* ================= 5) كشف الروت / التوقيع ================= */
function bypassRoot() {
  var checks = [
    ['java.io.File', 'exists', /(^|\/)su$|magisk|superuser|busybox|xposed|frida/i],
  ];
  checks.forEach(function (c) {
    try {
      var C = Java.use(c[0]);
      C[c[1]].overloads.forEach(function (ov) {
        ov.implementation = function () {
          var p = String(arguments[0] || '');
          if (c[2].test(p)) {
            log('ROOT check متخطّى: ' + p);
            return false;
          }
          return ov.call(this, ...arguments);
        };
      });
    } catch (e) {}
  });

  // Runtime.exec("su")
  try {
    var Runtime = Java.use('java.lang.Runtime');
    Runtime.exec.overload('java.lang.String').implementation = function (cmd) {
      if (/^su\b/.test(String(cmd))) {
        log('Runtime.exec(su) متخطّى');
        throw Java.use('java.io.IOException').$new('No such file or directory');
      }
      return this.exec(cmd);
    };
  } catch (e) {}

  // PackageManager.getPackageInfo (كشف التوقيع)
  try {
    var PM = Java.use('android.app.ApplicationPackageManager');
    PM.getPackageInfo.overloads.forEach(function (ov) {
      ov.implementation = function (pkg, flags) {
        return ov.call(this, pkg, flags);
      };
    });
  } catch (e) {}
  log('تخطّي الروت جاهز.');
}

/* ================= 6) مراقبة تحميل الكلاسات ================= */
function watchLoads() {
  try {
    var CL = Java.use('java.lang.ClassLoader');
    CL.loadClass.overload('java.lang.String').implementation = function (name) {
      var c = this.loadClass(name);
      try {
        if (inScope(name)) hookClass(Java.use(name), name);
      } catch (e) {}
      return c;
    };
    log('مراقبة تحميل الكلاسات شغالة.');
  } catch (e) {}
}

/* ================= التشغيل ================= */
Java.perform(function () {
  log('=========== ReKit Android Bypass ===========');
  log('الهدف: ' + (Process.arch || '') + ' / SDK ' + Java.androidVersion);
  hookPrefs();
  bypassSsl();
  bypassRoot();
  hookNetwork();
  hookAllLoaded();
  watchLoads();
  log('=========== جاهز — التطبيق دلوقتي حرّ ===========');
});
