# Third-Party Notices

This repository contains or downloads third-party software. The root `LICENSE` applies only to original ReKit GUI code and documentation authored for this project. It does **not** replace, change, or override the license of any third-party component.

## Components included in the repository

| Component | Location / identification | License | Copyright / source |
|---|---|---|---|
| Python 3.12 runtime | `_python/`; the distribution includes `_python/LICENSE.txt` | Python Software Foundation License 2.0 (PSF-2.0) | Python Software Foundation. See the license file shipped with the runtime and the [Python 3.12 license page](https://docs.python.org/3.12/license.html). |
| pefile | `pefile.py`; source header identifies pefile 2024.8.26 | MIT | Copyright (c) 2005-2024 Ero Carrera. A copy of the MIT terms is provided in [licenses/pefile-MIT.txt](licenses/pefile-MIT.txt). Upstream: [erocarrera/pefile](https://github.com/erocarrera/pefile). |
| Apktool | `rekit/bin/apktool.jar` | Apache License 2.0 (Apache-2.0), according to the [upstream Apktool project](https://github.com/iBotPeaches/Apktool) | Copyright and notices remain with the Apktool authors and contributors. See the [official Apache License 2.0 text](https://www.apache.org/licenses/LICENSE-2.0). |

## Tools downloaded or installed separately

The application setup scripts can download or install supporting tools such as Java JDK, Android SDK Build-Tools, Apktool, Frida tools, LIEF, and mitmproxy. These are separate projects and remain subject to the licenses, notices, and download terms published by their respective maintainers and distributors. Their licenses are not replaced by the root ReKit GUI license.

## Redistribution checklist

Before redistributing a build or source archive:

1. Include the root `LICENSE` for original ReKit GUI components.
2. Preserve `_python/LICENSE.txt` and all other notices shipped with the Python runtime.
3. Preserve the pefile MIT notice and the Apache-2.0 license and notices applicable to Apktool.
4. Review the licenses of any tools downloaded during setup; a locally downloaded tool is not automatically covered by the ReKit GUI license.
5. Do not remove copyright or attribution notices from third-party components.

This file is a component inventory based on the files and setup scripts currently present in the repository. It is not a substitute for reviewing the exact license files shipped inside each third-party archive or binary.
