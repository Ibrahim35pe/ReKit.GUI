/*
 * ReKit :: hooks/memdump.js
 * ---------------------------------------------------------------
 * سحب الذاكرة — بيفك تشفير الحمايات وقت التشغيل.
 *
 * الفكرة: البرنامج المحمي بيفك تشفير الكود في الرام وقت الشغل.
 * بنستنى يفتح، وبعدين نسحب الأجزاء المفكوكة على الديسك
 * عشان نحلّلها أو نباتشها.
 *
 * التشغيل:
 *   frida -f "C:\\app\\target.exe" -l memdump.js
 *   frida -U -f com.app -l memdump.js
 *
 * الناتج: مجلد rekit-dump/ فيه الموديولات + أي PE/ELF ملقوط في الرام
 * ---------------------------------------------------------------
 */

'use strict';

var OUT = (typeof REKIT_OUT !== 'undefined' && REKIT_OUT) ? REKIT_OUT : 'rekit-dump';
var MIN_SIZE = 64 * 1024;     // أقل من كده مش موديول
var MAX_SIZE = 900 * 1024 * 1024;

function log(s) { console.log('[ReKit] ' + s); }

function ensureDir(d) {
  try {
    var f = new File(d + '/.keep', 'wb');
    f.write('x'); f.flush(); f.close();
    return true;
  } catch (e) {
    log('مش قادر أعمل مجلد ' + d + ': ' + e);
    return false;
  }
}

function safeName(s) {
  return String(s).replace(/[^A-Za-z0-9._-]/g, '_').slice(0, 80);
}

function writeFile(path, bytes, size) {
  try {
    var f = new File(path, 'wb');
    f.write(bytes);
    f.flush();
    f.close();
    return true;
  } catch (e) {
    log('فشل الكتابة ' + path + ': ' + e);
    return false;
  }
}

/* ---------- 1) سحب كل الموديولات ---------- */
function dumpModules() {
  var mods = Process.enumerateModules();
  log('عدد الموديولات: ' + mods.length);
  var n = 0;
  mods.forEach(function (m) {
    if (m.size < MIN_SIZE || m.size > MAX_SIZE) return;
    // الموديولات النظامية مش محتاجينها
    if (/^(KERNEL|NTDLL|USER32|GDI32|ADVAPI32|SHELL32|OLE32|COMDLG32|WS2_32|KERNELBASE|MSVCRT|UCRTBASE|COMBASE|RPCRT4|SHCORE|WIN32U|GDI32FULL)/i.test(m.name)) return;
    var path = OUT + '/mod_' + safeName(m.name) + '_' + m.base.toString(16) + '.bin';
    try {
      var buf = Memory.readByteArray(m.base, Math.min(m.size, MAX_SIZE));
      if (writeFile(path, buf, m.size)) {
        log('  ✔ ' + m.name + ' @ ' + m.base + ' (' + (m.size / 1048576).toFixed(1) + ' MB)');
        n++;
      }
    } catch (e) {
      log('  ✘ ' + m.name + ': ' + e);
    }
  });
  log('اتسحب ' + n + ' موديول.');
}

/* ---------- 2) لقط أي PE/ELF مدفون في الرام ---------- */
function scanMemory() {
  log('بيدور على حمولات مدفونة في الرام...');
  var hits = 0;
  var ranges;
  try {
    ranges = Process.enumerateRanges('r--');
  } catch (e) {
    log('فشل تعداد الذاكرة: ' + e);
    return;
  }

  ranges.forEach(function (r) {
    if (r.size < MIN_SIZE || r.size > MAX_SIZE) return;
    var buf;
    try { buf = Memory.readByteArray(r.base, Math.min(r.size, 8 * 1024 * 1024)); } catch (e) { return; }
    if (!buf) return;
    var u8 = new Uint8Array(buf);

    // MZ (PE) أو \x7fELF
    for (var i = 0; i < u8.length - 64; i++) {
      var isPE = u8[i] === 0x4D && u8[i + 1] === 0x5A;
      var isELF = u8[i] === 0x7F && u8[i + 1] === 0x45 && u8[i + 2] === 0x4C && u8[i + 3] === 0x46;
      if (!isPE && !isELF) continue;

      // تحقق إضافي: لازمة تكون بداية صفحة
      if (i % 0x1000 !== 0 && i > 0) continue;

      var path = OUT + '/mem_' + (isPE ? 'pe' : 'elf') + '_' +
                 r.base.add(i).toString(16) + '.bin';
      var chunk = u8.slice(i, Math.min(u8.length, i + 32 * 1024 * 1024));
      if (writeFile(path, chunk, chunk.length)) {
        log('  🎯 لقطت ' + (isPE ? 'PE' : 'ELF') + ' عند ' + r.base.add(i) +
            ' (' + (chunk.length / 1048576).toFixed(1) + ' MB)');
        hits++;
      }
      break; // قسم واحد = لقطة واحدة
    }
  });
  log('إجمالي الحمولات الملقوطة: ' + hits);
}

/* ---------- 3) مسح للأنماط (تخطي الشروط) ---------- */
function scanPatches() {
  log('بيدور على أنماط القفز الشرطي (0F 84 / 74) القريبة من نص ترخيص...');
  var found = 0;
  try {
    Process.enumerateRanges('r-x').forEach(function (r) {
      if (r.size > 200 * 1024 * 1024) return;
      var pats = ['0F 84', '0F 85', '74', '75'];
      pats.forEach(function (p) {
        try {
          var res = Memory.scanSync(r.base, Math.min(r.size, 64 * 1024 * 1024), p);
          if (res.length > 0 && found < 5) {
            log('  نمط ' + p + ' × ' + res.length + ' في ' + r.base);
            found++;
          }
        } catch (e) {}
      });
    });
  } catch (e) {}
}

/* ---------- التشغيل ---------- */
log('=========== ReKit Memory Dump ===========');
log('الهدف: ' + Process.platform + ' / ' + Process.arch + ' / pid ' + Process.id);
log('المخرج: ' + OUT);
ensureDir(OUT);

// نستنى التطبيق يفتح ويفك تشفيره
setTimeout(function () {
  try { dumpModules(); } catch (e) { log('modules: ' + e); }
  try { scanMemory(); } catch (e) { log('scan: ' + e); }
  log('=========== خلص — شوف مجلد ' + OUT + ' ===========');
}, 6000);
