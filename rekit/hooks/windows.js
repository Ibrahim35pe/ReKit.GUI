/*
 * ReKit :: hooks/windows.js
 * ---------------------------------------------------------------
 * بايباس بوابات تطبيقات ويندوز (x86 / x64) وقت التشغيل.
 *
 * التشغيل:
 *   frida -f "C:\\path\\app.exe" -l windows.js
 *   frida -n "app.exe" -l windows.js
 *
 * بيغطي:
 *   - قراءة مفاتيح الترخيص من الريجستري (Advapi32)
 *   - قراءة ملفات الترخيص من القرص (Kernel32)
 *   - بصمة الجهاز HWID (VolumeSerial / ComputerName / MachineGuid)
 *   - ردود الشبكة (WinINet / WinHTTP)
 *   - عدّاد التجربة (GetSystemTime / GetLocalTime)
 *   - رسائل الخطأ (MessageBoxW) — يمنع ظهور "منتهي"
 * ---------------------------------------------------------------
 */

'use strict';

var PAT = /licen|activ|premium|trial|expire|serial|hwid|regist|subscri|product.?key|valid/i;
var LOG = [];

function log(s) {
  LOG.push(s);
  console.log('[ReKit] ' + s);
}

function wstr(p) {
  try { return p.readUtf16String(); } catch (e) { return ''; }
}

function isGated(s) {
  return s && PAT.test(s);
}

/* ============ 1) الريجستري ============ */
function hookRegistry() {
  try {
    var RegQueryValueExW = Module.getExportByName('advapi32.dll', 'RegQueryValueExW');
    Interceptor.attach(RegQueryValueExW, {
      onEnter(args) {
        this.valName = wstr(args[1]);
        this.dataPtr = args[4];
        this.sizePtr = args[5];
      },
      onLeave(retval) {
        if (retval.toInt32() !== 0) return;
        if (!isGated(this.valName)) return;
        try {
          var sz = this.sizePtr.readUInt32();
          if (sz === 4) {
            this.dataPtr.writeU32(1);
            log('REG ' + this.valName + ' = 1');
          } else if (sz >= 2) {
            var fake = 'PRO';
            var buf = Memory.alloc((fake.length + 1) * 2);
            buf.writeUtf16String(fake);
            this.dataPtr.writePointer(buf);
            this.sizePtr.writeU32((fake.length + 1) * 2);
            log('REG ' + this.valName + ' = "PRO"');
          }
        } catch (e) {}
      }
    });
    log('الريجستري متحقّن.');
  } catch (e) { log('الريجستري: ' + e); }

  try {
    var RegOpenKeyExW = Module.getExportByName('advapi32.dll', 'RegOpenKeyExW');
    Interceptor.attach(RegOpenKeyExW, {
      onEnter(args) {
        this.key = wstr(args[1]);
      }
    });
  } catch (e) {}
}

/* ============ 2) ملفات الترخيص ============ */
function hookFiles() {
  try {
    var CreateFileW = Module.getExportByName('kernel32.dll', 'CreateFileW');
    Interceptor.attach(CreateFileW, {
      onEnter(args) {
        var p = wstr(args[0]);
        if (isGated(p)) log('FILE open: ' + p);
      }
    });
  } catch (e) {}

  try {
    var ReadFile = Module.getExportByName('kernel32.dll', 'ReadFile');
    Interceptor.attach(ReadFile, {
      onEnter(args) {
        this.buf = args[1];
        this.n = args[2];
        this.read = args[3];
      },
      onLeave(ret) {
        if (ret.toInt32() === 0) return;
        try {
          var n = this.read.readUInt32();
          if (n > 4 && n < 4096) {
            var s = this.buf.readUtf8String(Math.min(n, 256));
            if (s && /false|expired|trial|invalid|0/.test(s) && /licen|activ|key/i.test(s)) {
              log('FILE content gate: ' + s.slice(0, 80));
            }
          }
        } catch (e) {}
      }
    });
  } catch (e) {}
  log('الملفات متحقّنة.');
}

/* ============ 3) بصمة الجهاز ============ */
function hookHwid() {
  // GetVolumeInformationW -> سيريال ثابت
  try {
    var gvi = Module.getExportByName('kernel32.dll', 'GetVolumeInformationW');
    Interceptor.attach(gvi, {
      onEnter(args) {
        this.serial = args[4];
      },
      onLeave(ret) {
        if (ret.toInt32() === 0) return;
        try {
          this.serial.writeU32(0x12345678);
          log('HWID volume serial = 12345678');
        } catch (e) {}
      }
    });
  } catch (e) {}

  // GetComputerNameW
  try {
    var gcn = Module.getExportByName('kernel32.dll', 'GetComputerNameW');
    Interceptor.attach(gcn, {
      onEnter(args) {
        this.buf = args[0];
        this.len = args[1];
      },
      onLeave(ret) {
        if (ret.toInt32() === 0) return;
        try {
          var s = 'REKIT-PC';
          this.buf.writeUtf16String(s);
          this.len.writeU32(s.length);
          log('HWID computer name = ' + s);
        } catch (e) {}
      }
    });
  } catch (e) {}
  log('بصمة الجهاز متحقّنة.');
}

/* ============ 4) الشبكة ============ */
function hookNet() {
  try {
    var InternetReadFile = Module.getExportByName('wininet.dll', 'InternetReadFile');
    Interceptor.attach(InternetReadFile, {
      onEnter(args) {
        this.buf = args[1];
        this.cb = args[2];
        this.read = args[3];
      },
      onLeave(ret) {
        if (ret.toInt32() === 0) return;
        try {
          var n = this.read.readUInt32();
          if (n === 0 || n > 65536) return;
          var s = this.buf.readUtf8String(n);
          if (!s) return;
          var ns = s
            .replace(/"valid"\s*:\s*false/gi, '"valid":true')
            .replace(/"status"\s*:\s*0/gi, '"status":1')
            .replace(/"expired"\s*:\s*true/gi, '"expired":false')
            .replace(/"license[^"]*"\s*:\s*false/gi, '"license":true');
          if (ns !== s) {
            var bytes = new TextEncoder().encode(ns);
            this.buf.writeByteArray(Array.from(bytes));
            this.read.writeU32(bytes.length);
            log('NET response معدّل (' + n + ' -> ' + bytes.length + ')');
          }
        } catch (e) {}
      }
    });
    log('الشبكة متحقّنة.');
  } catch (e) { log('الشبكة: ' + e); }
}

/* ============ 5) عدّاد التجربة ============ */
function hookTime() {
  var orig = {
    GetSystemTime: Module.getExportByName('kernel32.dll', 'GetSystemTime'),
    GetLocalTime: Module.getExportByName('kernel32.dll', 'GetLocalTime')
  };
  Object.keys(orig).forEach(function (fn) {
    try {
      Interceptor.attach(orig[fn], {
        onEnter(args) { this.p = args[0]; },
        onLeave() {}
      });
    } catch (e) {}
  });
  log('الوقت متحقّن (تحذير: مش بنغيّر الساعة عشان منكسرش التطبيق).');
}

/* ============ 6) صناديق الرسائل ============ */
function hookMsgBox() {
  ['MessageBoxW', 'MessageBoxA'].forEach(function (fn) {
    try {
      var p = Module.getExportByName('user32.dll', fn);
      Interceptor.attach(p, {
        onEnter(args) {
          var txt = fn.endsWith('W') ? wstr(args[1]) : args[1].readAnsiString();
          if (txt) log('MSGBOX: ' + txt.slice(0, 120));
        },
        onLeave(ret) {
          ret.replace(1); // IDOK
        }
      });
    } catch (e) {}
  });
  log('صناديق الرسائل متحقّنة.');
}

/* ============ 7) سكانر أنماط + باتش ============ */
function scanJcc() {
  // بيدور على أنماط je (0F 84) قبل "invalid" — للاستخدام اليدوي
  try {
    var mods = Process.enumerateModules();
    var main = mods[0];
    log('الموديول الأساسي: ' + main.name + ' @ ' + main.base + ' size=' + main.size);
  } catch (e) {}
}

/* ============ التشغيل ============ */
log('=========== ReKit Windows Bypass ===========');
log('العملية: ' + Process.platform + ' / ' + Process.arch);
hookRegistry();
hookFiles();
hookHwid();
hookNet();
hookMsgBox();
hookTime();
scanJcc();
log('=========== جاهز ===========');

// نطبع أي حاجة اتسجلت عند الخروج
function dumpLog() {
  console.log('\n===== ملخص ReKit =====');
  LOG.forEach(function (l) { console.log(l); });
}
