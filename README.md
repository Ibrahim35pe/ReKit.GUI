# ReKit GUI

<p align="center">
  <strong>واجهة عربية لتحليل ملفات Android وWindows محليًا</strong><br>
  Arabic RTL Desktop Interface · Local Analysis · HTML Reports
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Version-1.1-2563eb?style=for-the-badge" alt="Version 1.1">
  <img src="https://img.shields.io/badge/Platform-Windows-0078D4?style=for-the-badge" alt="Windows">
  <img src="https://img.shields.io/badge/Python-3.12-3776AB?style=for-the-badge" alt="Python 3.12">
  <img src="https://img.shields.io/badge/Interface-Arabic%20RTL-0F766E?style=for-the-badge" alt="Arabic RTL">
</p>

ReKit GUI is a Windows desktop application with an Arabic right-to-left interface for inspecting Android APK packages and Windows PE files. The interface is served locally and opened in the user's browser. The repository includes a portable Python runtime, so a separate Python installation is not required for the packaged application.

> **Authorized use only:** Analyze software that you own or are explicitly authorized to assess. Do not use this project to bypass licensing, subscriptions, authentication, access controls, or other security restrictions. Analysis results are heuristic and are not a guarantee that a file is safe or unsafe.

## Contents

- [Overview](#overview)
- [Features](#features)
- [Architecture](#architecture)
- [Requirements](#requirements)
- [Installation and launch](#installation-and-launch)
- [Portable Python runtime](#portable-python-runtime)
- [Android tool setup](#android-tool-setup)
- [Repository structure](#repository-structure)
- [Local data and privacy](#local-data-and-privacy)
- [Limitations](#limitations)
- [Screenshots](#screenshots)
- [Contributing and support](#contributing-and-support)
- [License](#license)

## Overview

ReKit GUI brings together two analysis areas:

| Area | Supported file types | Description |
|---|---|---|
| Android | APK | Package and manifest inspection, Smali-based static inspection, and HTML reporting |
| Windows | EXE, DLL | PE metadata, sections, imports, entropy indicators, hashes, and string inspection |

The regular workflow is managed through the graphical interface. The application starts a local HTTP service bound to the loopback interface and opens the UI in a web browser.

## Features

### Android APK analysis

- Inspect APK package contents and Android Manifest information.
- Review package name, activities, launcher activity, and related metadata.
- Perform rule-based inspection of Smali methods.
- Produce an Arabic HTML analysis report.
- Check whether the supporting Android toolchain is available.

### Windows executable analysis

- Inspect Portable Executable (PE) metadata.
- Identify architecture and enumerate PE sections.
- Calculate SHA-256 file hashes.
- Review section entropy and indicators associated with packing or compression.
- Inspect imported libraries and functions.
- Extract printable strings and generate an HTML report.

### Desktop interface

- Arabic, right-to-left (RTL) user interface.
- Browser-based local interface.
- Tool availability indicators.
- Background task execution with progress and log output.
- Local work and runtime directories.

## Architecture

The following diagram summarizes the main application flow:

```mermaid
flowchart TD
    U["User"] --> EXE["ReKit-GUI.exe"]
    EXE --> PY["Portable Python 3.12"]
    PY --> HTTP["Local HTTP service<br/>127.0.0.1"]
    HTTP <--> UI["Arabic web interface<br/>ui.html"]
    HTTP --> APK["Android analysis modules"]
    HTTP --> PE["Windows PE analysis modules"]
    APK --> TOOLS["Java · Apktool · Android Build-Tools"]
    APK --> REPORT["HTML reports"]
    PE --> REPORT
    REPORT --> LOCAL["Local work/results folder"]
```

## Requirements

- Windows for the packaged executable distributed in this repository.
- Extracted project directory (do not run the executable from inside the downloaded ZIP).
- Internet access when downloading the Android toolchain for the first time.
- Additional disk space for downloaded tools, temporary working files, and reports.

## Installation and launch

1. Open the [ReKit.GUI repository](https://github.com/Ibrahim35pe/ReKit.GUI).
2. Select **Code → Download ZIP**.
3. Extract the main project archive into a normal folder.
4. Open the extracted folder.
5. Run `ReKit-GUI.exe`.
6. The application opens its interface in your browser at a local address beginning with `http://127.0.0.1:`.

If Windows displays a security warning, verify that the executable came from the expected project source before deciding whether to run it.

## Portable Python runtime

The `_python/` directory contains the bundled Python runtime and its required support files. Keep this directory and its contents together.

**Do not extract `_python/python312.zip`.** The adjacent `python312._pth` configuration lists `python312.zip` as a Python import path, allowing the interpreter to read the standard-library modules directly from that archive.

In other words:

- Extract the **main project ZIP** once.
- Leave `_python/python312.zip` compressed.
- Do not delete `python.exe`, `python312.dll`, `.pyd` files, or the other runtime support files.
- Do not run the application from inside the main ZIP archive.

## Android tool setup

Some Android analysis operations require an additional toolchain. Use the **«تجهيز الأدوات»** tab in the application to download and prepare the supported components, including:

- Java JDK 17.
- Apktool.
- Android SDK Build-Tools 35.0.0.

The application stores the prepared toolchain under `_runtime/` in its working directory. The initial setup requires an internet connection; downloaded components can be reused on later runs.

Windows PE inspection does not require this Android toolchain.

## Repository structure

```text
ReKit.GUI/
├── ReKit-GUI.exe          # Packaged desktop launcher
├── app.py                 # Local application server and task handling
├── ui.html                # Arabic RTL user interface
├── icon.ico               # Application icon
├── _python/               # Portable Python runtime
│   ├── python.exe
│   ├── python312.dll
│   ├── python312._pth
│   └── python312.zip
├── pefile.py              # PE parsing dependency
├── ordlookup/             # Supporting definitions
└── rekit/
    ├── core/              # APK, PE, rules, and report modules
    ├── hooks/             # Runtime inspection components
    ├── mitm/              # Network inspection components
    └── bin/               # Bundled supporting tools
```

Runtime-generated directories and files may include:

- `_runtime/` — downloaded supporting tools.
- `work/` — temporary work and output files.
- `rekit-gui.log` — application diagnostic log.

## Local data and privacy

- The GUI service binds to `127.0.0.1` (loopback) rather than a public network interface by default.
- Selected samples are processed by the local application.
- Downloading the Android toolchain contacts the respective tool providers.
- Reports and logs may contain filenames, local paths, package metadata, or extracted strings. Review them before sharing.

## Limitations

- Rule-based results are heuristic; false positives and missed detections are possible.
- Packed, encrypted, obfuscated, or otherwise protected files may not expose all relevant information to static inspection.
- Android operations that depend on external tools are unavailable until those tools are installed.
- A successful analysis does not prove that a file is safe. An empty finding list does not prove that a file has no security issues.
- Use dedicated testing environments and obtain authorization before examining third-party software.

## Screenshots

No verified application screenshots are currently included in this repository. Actual screenshots from the running v1.1 interface can be added under `docs/screenshots/`. This section intentionally avoids using mockups or unrelated images as though they were real application captures.

## Contributing and support

To report a problem or propose an improvement:

1. Open the repository's [Issues](https://github.com/Ibrahim35pe/ReKit.GUI/issues).
2. Include the ReKit version and Windows version.
3. Describe the steps needed to reproduce the issue.
4. Attach relevant logs after removing private paths, credentials, and other sensitive information.

## License

A top-level project license is not currently present in the repository. Licenses bundled with third-party dependencies apply to those components and do not automatically define the license for the whole ReKit GUI project. A separate project-level license should be added before redistribution terms are stated.

---

## النسخة العربية

**ReKit GUI** تطبيق مكتبي بواجهة عربية من اليمين إلى اليسار لفحص وتحليل ملفات Android APK وملفات Windows التنفيذية من خلال واجهة رسومية محلية تُفتح في المتصفح.

### أهم المميزات

- فحص معلومات حزم APK وملف Android Manifest.
- استعراض بيانات ملفات Windows PE مثل المعمارية والأقسام وImports.
- حساب بصمة SHA-256 وتحليل مؤشرات إنتروبيا الأقسام.
- استخراج السلاسل النصية وإنشاء تقارير HTML عربية.
- بيئة Python 3.12 محمولة مرفقة بالمشروع.
- تجهيز أدوات Android من داخل الواجهة عند الحاجة.

### التشغيل

1. نزّل المشروع من GitHub باستخدام **Code → Download ZIP**.
2. فك ضغط ملف المشروع الرئيسي كاملًا.
3. افتح مجلد المشروع وشغّل `ReKit-GUI.exe`.
4. ستُفتح الواجهة في المتصفح على عنوان محلي يبدأ بـ `127.0.0.1`.

**تنبيه مهم:** لا تفك ضغط الملف الداخلي `_python/python312.zip`. إعدادات Python المرفقة تجعله مسارًا مباشرًا للمكتبات. اترك مجلد `_python` وملفاته كما هي.

استخدم البرنامج فقط لفحص البرامج والملفات التي تملكها أو لديك تصريح صريح بتحليلها. لا تستخدمه لتعطيل التراخيص أو الاشتراكات أو تسجيل الدخول أو تجاوز ضوابط الحماية.

**المستودع:** [Ibrahim35pe/ReKit.GUI](https://github.com/Ibrahim35pe/ReKit.GUI)
