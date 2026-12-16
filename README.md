# ReKit GUI

<p align="center">
  <strong>أداة هندسة عكسية وفحص وتعديل تطبيقات Android وبرامج Windows</strong><br>
  Windows Desktop · Arabic RTL · APK · EXE / DLL · Runtime Inspection
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="MIT License"></a>
  <img src="https://img.shields.io/badge/Version-1.1-2563eb" alt="Version 1.1">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D4" alt="Windows">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Interface-Arabic%20RTL-0F766E" alt="Arabic RTL">
</p>

**ReKit GUI** هو برنامج سطح مكتب لنظام Windows مخصص للهندسة العكسية وفحص وتعديل البرامج. يوفّر واجهة رسومية عربية تعمل محليًا في المتصفح، ويجمع أدوات للتعامل مع تطبيقات Android بصيغة APK وبرامج Windows بصيغ EXE وDLL.

**بشكل صريح، ماذا يفعل؟** يفحص بنية التطبيقات وكودها بحثًا عن نقاط التحقق مثل الترخيص والاشتراك والتفعيل وتسجيل الدخول؛ يحتوي على وظائف لتعديل بعض نتائج ومنطق التحقق داخل الملفات، وإعادة بناء APK وتوقيعه؛ يحلل ملفات Windows التنفيذية ويتيح تعديل بايتات محددة؛ ويضم مكونات لفحص وقت التشغيل والذاكرة وحركة الشبكة.

> **حدود المنصة:** ReKit نفسه في هذا المستودع تطبيق Windows. يستطيع فحص ملفات Android APK، لكن لا يوجد هنا تطبيق ReKit بصيغة APK يعمل على هاتف Android.

> **الاستخدام المصرّح به فقط:** قد تؤثر وظائف التعديل وفحص الشبكة في آليات الترخيص أو المصادقة. استخدمها حصريًا على برامج تملكها أو لديك تفويض مكتوب لاختبارها. لا تستخدمها لتعطيل اشتراكات أو تراخيص أطراف أخرى، أو لتجاوز تسجيل الدخول أو ضوابط الوصول، أو للحصول على خدمات دون إذن.

---

## المحتويات

- [وظائف البرنامج](#وظائف-البرنامج)
- [تفاصيل الوحدات](#تفاصيل-الوحدات)
- [واجهة المستخدم](#واجهة-المستخدم)
- [البنية الداخلية](#البنية-الداخلية)
- [التشغيل](#التشغيل)
- [بيئة Python المحمولة](#بيئة-python-المحمولة)
- [تجهيز أدوات Android](#تجهيز-أدوات-android)
- [ملفات المشروع](#ملفات-المشروع)
- [الخصوصية والملفات المحلية](#الخصوصية-والملفات-المحلية)
- [القيود](#القيود)
- [التراخيص](#التراخيص)

## وظائف البرنامج

| الوظيفة | ما يفعله البرنامج |
|---|---|
| فحص APK | قراءة بنية APK وملف Manifest وملفات Smali، واستخراج الأنشطة ومؤشرات التحقق |
| تحليل بوابات التطبيق | البحث بقواعد مضمّنة عن دوال ومؤشرات مرتبطة بالترخيص والتفعيل والاشتراك والدخول والصلاحيات |
| تعديل APK | يحتوي المحرك على وظائف لتعديل مقاطع Smali وبعض إعدادات الأنشطة، ثم إعادة بناء الحزمة وتوقيعها |
| تحليل EXE / DLL | تحليل بنية Windows PE، المعمارية، الأقسام، Imports، الإنتروبيا، السلاسل النصية ومؤشرات التغليف |
| تعديل ملفات Windows | يحتوي على وظائف لتغيير بايتات محددة في ملف PE مع إنشاء نسخة احتياطية، عند استخدام المسار المخصص لذلك |
| فحص وقت التشغيل | سكربتات Frida لفحص سلوك عمليات Android وWindows |
| فحص الذاكرة | مكونات لاستخراج وحدات وبيانات من ذاكرة العملية لأغراض التحليل |
| فحص حركة الشبكة | مكوّن mitmproxy لتسجيل طلبات واستجابات الشبكة، ويتضمن الكود منطقًا للتعامل مع بعض حقول الاستجابة |
| التقارير | إنشاء تقارير HTML بنتائج تحليل APK وملفات PE |

هذه الوظائف ليست ضمانًا لنجاح التحليل أو التعديل مع كل برنامج. بعض الوحدات تحتاج أدوات خارجية وإعدادًا منفصلًا، وقد لا تكون كل وحدة ظاهرة كزر مستقل في الواجهة الرسومية.

## تفاصيل الوحدات

### 1. Android APK

يعالج هذا الجزء ملفات APK، وليس تثبيت ReKit على Android:

- فك بنية APK باستخدام Apktool.
- قراءة Android Manifest واستخراج اسم الحزمة والأنشطة ونشاط بدء التشغيل.
- فحص ملفات Smali باستخدام قاعدة قواعد وأنماط مضمّنة في ReKit.
- عرض النتائج التي يكتشفها المحرك، ومنها مؤشرات الترخيص والاشتراك والتفعيل والمصادقة.
- إنشاء تقرير HTML.
- يضم محرك APK وظائف لتعديل بعض مقاطع Smali، وإعادة بناء الحزمة، وتوقيعها، والتحقق من التوقيع عند توفر متطلبات البناء.

### 2. Windows EXE / DLL

- تحليل ملفات Portable Executable.
- تحديد المعمارية وقراءة أقسام PE.
- حساب SHA-256.
- تحليل إنتروبيا الأقسام ومؤشرات التغليف والضغط.
- قراءة مكتبات ودوال الاستيراد.
- استخراج السلاسل النصية.
- إنشاء تقرير HTML.
- واجهة لتعديل بايتات Hex محددة في ملف Windows، مع نسخة احتياطية تلقائية وفق تنفيذ المحرك.

### 3. Runtime Inspection وFrida

يحتوي `rekit/hooks/` على سكربتات لفحص سلوك البرامج أثناء التشغيل:

- `android.js`: مكوّن فحص وقت تشغيل تطبيقات Android.
- `windows.js`: مكوّن فحص وقت تشغيل برامج Windows.
- `dump.js`: مكوّن مساعد للفحص أثناء التشغيل.
- `memdump.js`: مكوّن لاستخراج بيانات ووحدات من الذاكرة.

تتطلب هذه المكونات بيئة Frida متوافقة، وقد تتطلب صلاحيات أو جهاز اختبار مخصصًا. وجود السكربت لا يعني أنه يعمل تلقائيًا على كل جهاز أو برنامج.

### 4. Network Inspection

يحتوي `rekit/mitm/gateway.py` على إضافة لـ mitmproxy لتسجيل حركة HTTP(S) ومعالجة بعض حقول الاستجابة. هذا مكوّن منفصل يحتاج تثبيت mitmproxy وإعداد بيئة اختبار تملكها أو لديك تفويض لاختبارها.

## واجهة المستخدم

الإصدار الحالي يعرض أربعة تبويبات رئيسية:

| التبويب | المحتوى |
|---|---|
| Android (APK) | اختيار APK، الفحص، عرض النتائج، تشغيل إجراءات البناء المتاحة وفتح التقرير |
| Windows (EXE) | تحليل EXE/DLL وعرض بيانات PE، وواجهة Hex Patch |
| Memory Dump | إدخال هدف الفحص وتشغيل مهمة استخراج الذاكرة وفق دعم البيئة |
| Tool Setup | تنزيل وتجهيز Java وApktool وAndroid Build-Tools |

الواجهة عربية باتجاه RTL، ويشغّلها التطبيق من خلال خادم محلي مربوط بعنوان loopback على `127.0.0.1`.

## البنية الداخلية

```mermaid
flowchart TD
    A["ReKit-GUI.exe"] --> B["Python 3.12 Portable"]
    B --> C["Local HTTP Server<br/>127.0.0.1"]
    C <--> D["Arabic RTL UI<br/>ui.html"]
    C --> E["APK / Smali Engine"]
    C --> F["Windows PE Engine"]
    C --> G["Runtime Inspection Modules"]
    G --> H["Frida scripts"]
    G --> I["Memory inspection"]
    C --> J["HTML Report Engine"]
    E --> J
    F --> J
    K["mitmproxy component"] -. "separate setup" .-> G
```

## التشغيل

1. افتح [المستودع على GitHub](https://github.com/Ibrahim35pe/ReKit.GUI).
2. اختر **Code → Download ZIP**.
3. فك ضغط أرشيف المشروع الرئيسي بالكامل إلى مجلد عادي.
4. افتح المجلد المستخرج.
5. شغّل `ReKit-GUI.exe`.
6. يفتح التطبيق الواجهة في المتصفح على عنوان محلي يبدأ بـ `http://127.0.0.1:`.

**مهم:** ملف `ReKit-GUI.exe` حجمه صغير لأنه مشغّل ضمن حزمة متعددة الملفات، وليس نسخة مستقلة مكتفية بذاتها. لا تنقل EXE وحده؛ يجب أن تظل المجلدات والملفات المجاورة له موجودة.

## بيئة Python المحمولة

يحتوي `_python/` على مفسّر Python 3.12 وملفاته الثنائية ومكتبته القياسية.

- فك ضغط ملف المشروع الرئيسي فقط.
- اترك `_python/python312.zip` مضغوطًا.
- ملف `python312._pth` يضيف الأرشيف إلى مسارات استيراد Python.
- لا تحذف `python.exe` أو `python312.dll` أو ملفات `.pyd` أو DLLs المرفقة.

## تجهيز أدوات Android

من تبويب **«تجهيز الأدوات»** يمكن إعداد الأدوات التي يحتاجها مسار بناء APK، ومنها:

- Java JDK 17.
- Apktool.
- Android SDK Build-Tools 35.0.0.

يُحفظ التجهيز تحت `_runtime/` ويحتاج التنزيل الأول إلى اتصال بالإنترنت. وقد تحتاج مكونات فحص وقت التشغيل إلى Frida أو mitmproxy بصورة منفصلة.

## ملفات المشروع

```text
ReKit.GUI/
├── README.md
├── README-ar.txt
├── LICENSE
├── THIRD-PARTY-NOTICES.md
├── licenses/
│   └── pefile-MIT.txt
├── ReKit-GUI.exe
├── app.py
├── ui.html
├── icon.ico
├── _python/                 # Python portable runtime
├── pefile.py                # PE parsing library
├── ordlookup/               # Supporting definitions
└── rekit/
    ├── core/                # APK, Smali, PE, rules, reports
    ├── hooks/               # Frida inspection scripts
    ├── mitm/                # mitmproxy component
    └── bin/                 # Supporting binaries, including Apktool
```

## الخصوصية والملفات المحلية

- واجهة ReKit تعمل على loopback `127.0.0.1` افتراضيًا.
- ملفات العمل والتقارير تحفظ محليًا في مجلدات التشغيل.
- إعداد أدوات Android يتصل بمصادر الأدوات لتنزيلها.
- قد تحتوي التقارير والسجلات على مسارات محلية أو أسماء حزم أو نصوص مستخرجة؛ راجعها قبل مشاركتها.

## القيود

- الفحص القائم على القواعد احتمالي وقد ينتج نتائج غير دقيقة أو يفوّت مؤشرات.
- التطبيقات المغلفة أو المشفرة أو شديدة التشويش قد لا يمكن تحليلها بالكامل.
- إعادة بناء APK وتوقيعه لا يحتفظ بتوقيع المطوّر الأصلي؛ لذلك قد لا يقبل التطبيق الناتج كتحديث فوق النسخة الرسمية.
- وظائف Frida والذاكرة والشبكة تتطلب إعدادًا خارجيًا وبيئة متوافقة.
- تحليل الملف لا يثبت أنه آمن، وعدم ظهور نتائج لا يثبت خلوه من المخاطر.

## لقطات الشاشة

لا توجد حاليًا صور مؤكدة لواجهة البرنامج ضمن المستودع. يمكن إضافة صور ملتقطة من التطبيق الفعلي لاحقًا داخل `docs/screenshots/`. صورة صفحة GitHub أو صورة تمثيلية لا تُعد لقطة لواجهة ReKit.

## التراخيص

- **كود ReKit الأصلي:** مرخص بموجب MIT License — راجع [LICENSE](LICENSE).
- **Python المرفق:** له ترخيص PSF 2.0 الخاص به في [`_python/LICENSE.txt`](_python/LICENSE.txt).
- **pefile:** مكتبة خارجية بترخيص MIT؛ راجع [`licenses/pefile-MIT.txt`](licenses/pefile-MIT.txt).
- **Apktool:** مشروع خارجي بترخيص Apache 2.0؛ راجع [مستودع Apktool](https://github.com/iBotPeaches/Apktool) و[نص Apache 2.0 الرسمي](https://www.apache.org/licenses/LICENSE-2.0).
- **بقية الأدوات الخارجية:** Java وAndroid SDK Build-Tools وFrida وmitmproxy وLIEF تخضع لتراخيص وشروط الجهات المطوّرة والموزّعة لها.

لجرد المكونات وروابط تراخيصها راجع [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). لا تستبدل تراخيص المكونات الخارجية برخصة MIT الخاصة بكود ReKit الأصلي.

---

## English

**ReKit GUI** is a Windows desktop reverse-engineering, inspection, and patching application with an Arabic RTL interface. It analyzes Android APK packages and Windows EXE/DLL files. Its implemented components include APK/Manifest/Smali inspection, rule-based discovery of license, subscription, activation, sign-in, and permission checks, selected Smali modification and APK rebuild/signing workflows, PE metadata and section analysis, byte-level PE patching, Frida runtime-inspection scripts, memory extraction components, and a mitmproxy-based network inspection module.

The Android reference describes the **APK files ReKit can inspect**. This repository does not provide a native Android APK build of ReKit.

Use the software only on applications and systems you own or are explicitly authorized to assess.

**Repository:** [Ibrahim35pe/ReKit.GUI](https://github.com/Ibrahim35pe/ReKit.GUI)
