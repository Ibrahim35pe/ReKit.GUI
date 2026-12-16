/*
 * ReKit :: hooks/dump.js
 * ---------------------------------------------------------------
 * كاشف البوابة — بيطلّع كل الكلاسات/الميثودز اللي شكلها بوابة
 * في تطبيق محمي (اسم الكلاسات متغيّر/مشفر).
 *
 * التشغيل:
 *   frida -U -f com.target.app -l dump.js --no-pause
 *
 * الناتج: تقرير في الكونسول + ملف /sdcard/rekit-dump.txt
 * ---------------------------------------------------------------
 */

'use strict';

var KEYWORDS = [
  'licen', 'activ', 'premium', 'subscri', 'purchase', 'trial',
  'unlock', 'vip', 'paid', 'full', 'auth', 'login', 'signin',
  'verify', 'valid', 'check', 'expire', 'hwid', 'serial', 'device'
];

var OUT = [];
var done = {};

function out(s) {
  OUT.push(s);
  console.log(s);
}

function interesting(name) {
  var l = name.toLowerCase();
  for (var i = 0; i < KEYWORDS.length; i++) {
    if (l.indexOf(KEYWORDS[i]) >= 0) return true;
  }
  return false;
}

function dump() {
  var classes;
  try { classes = Java.enumerateLoadedClassesSync(); } catch (e) { out('ERR ' + e); return; }

  out('### ReKit Dump — ' + new Date().toISOString());
  out('### كلاسات محمّلة: ' + classes.length);
  out('');

  var hits = 0;
  classes.forEach(function (cn) {
    if (cn.indexOf('[') === 0 || cn.indexOf('.') < 0) return;
    var C;
    try { C = Java.use(cn); } catch (e) { return; }
    var methods;
    try { methods = C.class.getDeclaredMethods(); } catch (e) { return; }

    var lines = [];
    for (var i = 0; i < methods.length; i++) {
      var m = methods[i];
      var mn;
      try { mn = m.getName(); } catch (e) { continue; }
      var rt;
      try { rt = m.getReturnType().getName(); } catch (e) { rt = '?'; }
      var ps = [];
      try {
        var pt = m.getParameterTypes();
        for (var k = 0; k < pt.length; k++) ps.push(pt[k].getName());
      } catch (e) {}
      var sig = mn + '(' + ps.join(',') + ') : ' + rt;
      if (interesting(mn) || interesting(cn)) {
        lines.push('    ' + sig);
      }
    }
    if (lines.length) {
      hits++;
      out('[' + cn + ']');
      lines.slice(0, 40).forEach(function (l) { out(l); });
      if (lines.length > 40) out('    ... +' + (lines.length - 40));
      out('');
    }
  });
  out('### كلاسات فيها إشارات بوابة: ' + hits);

  // نحاول نكتب على الذاكرة
  try {
    var F = Java.use('java.io.FileWriter');
    var w = F.$new('/sdcard/rekit-dump.txt');
    var BW = Java.use('java.io.BufferedWriter').$new(w);
    OUT.forEach(function (l) { BW.write(l); BW.newLine(); });
    BW.close();
    out('### اتكتب في /sdcard/rekit-dump.txt');
  } catch (e) {
    out('### مش قادر أكتب الملف: ' + e);
  }
}

Java.perform(function () {
  // نستنى شوية عشان التطبيق يحمّل كلاساته
  setTimeout(function () {
    try { dump(); } catch (e) { console.log('FATAL ' + e); }
  }, 3000);
});
