# Third-Party Notices & Dual-Flavor Licensing

Licensing depends on the component. The following terms cover SealBox's own code. Bundled assets, dependencies and the dynamically loaded archive library retain their upstream licenses.

| Source component | License |
| --- | --- |
| C++ adapter (`engine/sealbox-engine-7z`), `sealbox-7z-sys`, `sealbox-core`, `sealbox-sdk`, `sealbox-cli` and `sealbox-ffi` | [Apache-2.0](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/LICENSE-APACHE) **OR** [MIT](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/LICENSE-MIT), at your option |
| Desktop frontend (`sealbox-desktop`) | [GPL-3.0-or-later](LICENSE). The combined desktop binary uses Slint's GPLv3 option. |

The `sealbox-ffi` crate uses Mozilla's [UniFFI](https://github.com/mozilla/uniffi-rs) under [MPL-2.0](https://www.mozilla.org/MPL/2.0/). Its license applies to the covered files. The Rust crate licenses do not replace it.

This document summarizes the licenses of native and Rust third-party components incorporated into or dynamically loaded by SealBox, as well as the strict licensing boundary between SealBox's **`full`** and **`foss`** distribution flavors.

---

The [SealBox Core source tree](https://github.com/Agugu-official/sealbox-core/tree/v0.1.1) supplies the SDK, CLI, native adapter, UniFFI bindings and the `scripts/build-7z.*` tools referenced below. The product pins the SDK revision in `Cargo.lock` and the matching native release in `scripts/core-release.json`. Windows and Linux distributions include `LICENSE` (GPL), `LICENSE-APACHE`, `LICENSE-MIT` and this combined notice.

## 1. Dual-Flavor Distribution (`full` vs `foss`) & UnRAR Isolation

Cargo selects the adapter flavor. The desktop forwards `foss` via the SDK to the core. The CLI and FFI forward it directly to the core. The core forwards it to `sealbox-7z-sys`, which sets the CMake switch. A conflicting `SEALBOX_ENABLE_UNRAR` environment setting fails the build. The separately built 7-Zip library must match this selection.

| Flavor | Engine & Build Configuration | RAR / RAR5 Decompression | License Compliance Scope |
| :--- | :--- | :--- | :--- |
| **`full`** (default) | `SEALBOX_ENABLE_UNRAR=ON`, `scripts/build-7z.ps1` (default), `scripts/package-win-portable.ps1` | Enabled (read/extract only via `7z.dll` / `7z.so` / `7z.dylib`) | Includes the non-OSI **unRAR license restriction** (GitHub Releases / direct downloads) |
| **`foss`** | `SEALBOX_ENABLE_UNRAR=OFF`, Cargo `--features foss` for each top-level package, `scripts/build-7z.ps1 -Foss`, `scripts/package-win-portable.ps1 -Foss` | **Excluded** (RAR objects stripped from `7z.dll` / `7z.so` / `7z.dylib` and disabled in `sealbox-engine-7z`) | **Pure OSI-approved open-source & public-domain components only** (suitable for F-Droid and strict FOSS channels) |

### unRAR License Restriction (`full` flavor ONLY — excluded from `foss`)

In **`full`** builds, RAR / RAR5 decompression in `7z.dll` / `7z.so` / `7z.dylib` (`CPP/7zip/Compress/Rar*`) is derived from the unRAR source code:

- All copyrights to RAR and the original unRAR code are owned by **Alexander Roshal**.
- Those files are governed by both the **GNU LGPL v2.1+** and the **unRAR license restriction** (a non-OSI restriction):

> The unRAR sources cannot be used to re-create the RAR compression algorithm, which is proprietary. Distribution of modified unRAR sources in separate form or as a part of other software is permitted, provided that it is clearly stated in the documentation and source comments that the code may not be used to develop a RAR (WinRAR) compatible archiver.

SealBox uses unRAR decompression strictly for reading/extracting existing RAR archives in `full` builds and never implements RAR compression. In **`foss`** builds (`SEALBOX_ENABLE_UNRAR=OFF` / `-Foss`), all unRAR source/object files and format handlers are excluded.

---

## 2. Native Archive Engine: `7-Zip` & `mcmilk/7-Zip-zstd`

SealBox's thin C++17 COM adapter (`engine/sealbox-engine-7z`) dynamically loads the native `7z.dll` / `7z.so` / `7z.dylib` shared library at runtime and discovers formats through 7-Zip v23+ COM vtables. By default, SealBox builds against [`mcmilk/7-Zip-zstd`](https://github.com/mcmilk/7-Zip-zstd) (default tag `v26.05-v1.5.7-R1` in `scripts/build-7z.ps1`, `scripts/build-7z.sh`, and `android/scripts/build-android-native.ps1`), and also supports building against upstream official 7-Zip ([`ip7z/7zip`](https://github.com/ip7z/7zip)) via `-Upstream official` / `--upstream official`.

The Windows, Linux and macOS archive libraries (`7z.dll`, `7z.so` and `7z.dylib`) are distributed separately from the adapter. Windows packages also include the 7-Zip self-extracting modules `7z.sfx` and `7zCon.sfx` (LGPL-2.1-or-later). See the [upstream distribution terms](https://www.7-zip.org/license.txt), [LGPL v2.1 text](https://www.gnu.org/licenses/old-licenses/lgpl-2.1.html) and [source for the default 7-Zip-zstd release](https://github.com/mcmilk/7-Zip-zstd/tree/v26.05-v1.5.7-R1).

### Upstream 7-Zip
- **Copyright**: Copyright (C) 1999–2026 Igor Pavlov ([https://www.7-zip.org/](https://www.7-zip.org/))
- **Licenses**:
  - Most 7-Zip source files: **GNU Lesser General Public License v2.1 or later (`LGPL-2.1-or-later`)**
  - LZMA SDK portions: **Public Domain** (Igor Pavlov)
  - LZFSE decoder (`CPP/7zip/Compress/LzfseDecoder.cpp`, derived from Apple Inc.): **BSD-3-Clause**
  - Zstd decoder (`C/zstd/*`, derived from Facebook/Meta): **BSD-3-Clause**
  - XXH64 (`C/Xxh64.c`, derived from Yann Collet): **BSD-2-Clause**
  - RAR decompression (`CPP/7zip/Compress/Rar*`, **`full` flavor only**): **LGPL-2.1-or-later with unRAR license restriction** (omitted in `foss` builds)

### `mcmilk/7-Zip-zstd` Codec & Cipher Extensions
- **Upstream**: Tino Reichardt & contributors ([https://github.com/mcmilk/7-Zip-zstd](https://github.com/mcmilk/7-Zip-zstd))
- **Bundled codec / cipher licenses**:
  - **Zstandard (`zstd`)** (Yann Collet / Meta): **BSD-3-Clause**
  - **Brotli** (Google): **MIT**
  - **LZ4** (Yann Collet): **BSD-2-Clause**
  - **LZ5** & **Lizard** (Przemyslaw Skibinski): **BSD-2-Clause**
  - **Fast-LZMA2** (Conor McCarthy): **BSD-3-Clause**
  - **Extended cipher plugins** (XChaCha20, XChaCha20-Poly1305, Ascon, AEGIS integrations): **LGPL-2.1-or-later**

---

## 3. Embedded Database: Bundled SQLite

- **Component**: **SQLite** ([https://www.sqlite.org/](https://www.sqlite.org/)), statically bundled into `sealbox-core` via `rusqlite` (`features = ["bundled"]`) / `libsqlite3-sys` for the local encrypted password vault (paired with pure-Rust Argon2id + AES-256-GCM; no OpenSSL).
- **License**:
  - SQLite C amalgamation: **Public Domain** (dedicated to the public domain by its authors)
  - `rusqlite` & `libsqlite3-sys` Rust bindings: **MIT**

---

## 4. Desktop GUI Framework: Slint

- **Component**: **`slint`** and **`slint-build`** (SixtyFPS GmbH, [https://slint.dev/](https://slint.dev/)), used by `crates/sealbox-desktop`.
- **Upstream Multi-License**: `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0`
- **Usage in SealBox**: The desktop frontend source uses `GPL-3.0-or-later`. The combined desktop binary is distributed under GPLv3, using [Slint's GPL-3.0-only option](https://slint.dev/pricing.html).

---

Selected dependencies from the [product workspace](Cargo.toml) and the [Core workspace](https://github.com/Agugu-official/sealbox-core/blob/v0.1.1/Cargo.toml) are listed below.

Direct third-party dependencies declared in the root workspace [`Cargo.toml`](Cargo.toml) (SPDX identifiers verified against `cargo metadata`):

| Category | Crate(s) | License (SPDX) |
| :--- | :--- | :--- |
| **Desktop UI** | `slint`, `slint-build` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` |
| **Mobile / Native FFI** (`sealbox-ffi`) | `uniffi` | `MPL-2.0` |
| **Encrypted Local Vault** | `rusqlite` (`bundled` SQLite) | `MIT` (Rust bindings) + **Public Domain** (SQLite) |
| **Pure-Rust Cryptography & Hashing** | `argon2`, `hkdf`, `hmac`, `crc32fast`, `blake2`, `sha2`, `sha1`, `md-5` | `MIT OR Apache-2.0` |
| **Pure-Rust Cryptography & Hashing** | `zeroize`, `aes-gcm` | `Apache-2.0 OR MIT` |
| **Pure-Rust Cryptography & Hashing** | `blake3` | `CC0-1.0 OR Apache-2.0 OR Apache-2.0 WITH LLVM-exception` |
| **Encoding Detection & Repair** | `chardetng` | `Apache-2.0 OR MIT` |
| **Encoding Detection & Repair** | `encoding_rs` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` |
| **Core, Concurrency & Preview** | `thiserror`, `serde`, `serde_json`, `rayon`, `image` | `MIT OR Apache-2.0` |
| **Native File Dialogs** | `rfd` | `MIT` |
| **CLI & Build / Platform Glue** | `clap`, `windows-sys`, `cmake` | `MIT OR Apache-2.0` |

The complete resolved Rust dependency graph and declared licenses can be inspected with `cargo metadata --locked --format-version 1`.

---

## 6. Desktop File & Folder Icons: `vscode-material-icon-theme`

- **Component**: **`material-extensions/vscode-material-icon-theme`** ([https://github.com/material-extensions/vscode-material-icon-theme](https://github.com/material-extensions/vscode-material-icon-theme))
- **Pinned Upstream Version**: tag `v5.41.0` (tag object `c983b865539c0522af8717702290bb6efe2a7c11`, peeled commit `fc676cab6b20f7db908c22bebc518a51349bf8e0`)
- **Packaged Asset**: `crates/sealbox-desktop/assets/icons/material-atlas.png` (768×528 RGBA8 lossless PNG sprite atlas, 16×11 grid of 48×48 cells with 2px transparent safety margin; compiled into `sealbox-desktop` via Slint `@image-url`)
- **SHA-256**: `0692963FF0AAC52DEBDAA0F480AA028BF92B41DF6C9AA2CD64381436545AFE97`
- **Transformations**: Selected SVGs rasterized via `resvg` into 44×44 centered slots inside 48×48 cells; `hpp.svg` and `h.svg` recolored from `#0288d1` to `#ab47bc` to distinguish headers from source files; open-folder variants substitute upstream `folderIconOpen` path from `src/core/generator/folderGenerator.ts`; Row 1 (indices 16..31) contains HSL-darkened Light-mode contrast variants of Row 0 (indices 0..15).
- **License**: **MIT License**

```text
The MIT License (MIT)
Copyright (c) 2025 Material Extensions

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
```
