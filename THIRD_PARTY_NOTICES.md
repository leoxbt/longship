# Third-Party Notices

longship is dual-licensed under MIT or Apache-2.0 (see [LICENSE-MIT](LICENSE-MIT) and [LICENSE-APACHE](LICENSE-APACHE)).

## Checked-in hardware-wallet WebAssembly module (`bhwi`)

Files:

- `crates/server/assets/hw/bhwi_wasm.js`
- `crates/server/assets/hw/bhwi_wasm_bg.wasm`
- `crates/server/assets/hw/BUILD.txt`

These files are compiled from the `bhwi-wasm` crate of **wizardsardine/bhwi** with four local patches applied, and checked in so ordinary builds do not require a `wasm32` toolchain.

- **Upstream project:** https://github.com/wizardsardine/bhwi
- **Pinned upstream commit:** `197ec97807b6cbc68504297eafc17eba0a2d46cf`
- **Upstream licence:** BSD-3-Clause (`LICENSE`, Copyright (c) 2025, Wizardsardine). The `bhwi-wasm` build enables the `bitbox` feature, whose BitBox02 integration is additionally licensed under Apache-2.0 (`BITBOX_LICENSE`, Copyright 2023-2025 Shift Crypto AG, Switzerland).
- **Local patches** (in `scripts/bhwi/`, carried until merged upstream):
  - `scripts/bhwi/0001-bhwi-wasm-trezor-over-webusb.patch` — adds Trezor (codec v1) over WebUSB, host passphrase support, passphrase toggle, richer `get_info`, and stale-report resync.
  - `scripts/bhwi/0002-bhwi-trezor-host-protocol-safe-7.patch` — adds Trezor Host Protocol (THP) support for Trezor Safe 7, using `trezor-thp` (`=0.1.1`, `MIT OR Apache-2.0`) and `trezor-noise-rust-crypto` (`=0.6.2`, `Unlicense`).
  - `scripts/bhwi/0003-bhwi-wasm-ledger-any-product-name.patch` — lets a Ledger connect whatever its WebHID product name; the picker's vendor id filter is unchanged.
  - `scripts/bhwi/0004-bhwi-trezor-fingerprint-from-an-account-key.patch` — a Trezor's master fingerprint is read from a request for an account key (`m/84'/coin'/0'`), not for the root key, which Trezor firmware 2.13.1 and later warns about.
- **Rebuilding and verification:** `scripts/build-bhwi-wasm.sh` checks out the pinned commit, applies the patches in order, builds the WebAssembly bundle with remapped paths, and writes the toolchain version and SHA-256 checksums to `crates/server/assets/hw/BUILD.txt`.

### `wizardsardine/bhwi` licence text (BSD-3-Clause)

```text
BSD 3-Clause License

Copyright (c) 2025, Wizardsardine
All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this
   list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice,
   this list of conditions and the following disclaimer in the documentation
   and/or other materials provided with the distribution.

3. Neither the name of the copyright holder nor the names of its
   contributors may be used to endorse or promote products derived from
   this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE
FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY,
OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Bundled fonts (SIL Open Font License 1.1)

Files under `crates/server/assets/fonts/` (served same-origin so the browser makes zero external requests):

- `space-grotesk-500.woff2` — **Space Grotesk** (Copyright 2020 The Space Grotesk Project Authors, https://github.com/floriankarsten/space-grotesk), licensed under the **SIL Open Font License 1.1**.
- `dm-sans.woff2` — **DM Sans** (Copyright 2014 The DM Sans Project Authors, https://github.com/googlefonts/dm-fonts), licensed under the **SIL Open Font License 1.1**.
- `ibm-plex-mono-400.woff2` — **IBM Plex Mono** (Copyright 2017 IBM Corp., https://github.com/IBM/plex), licensed under the **SIL Open Font License 1.1**.

### SIL Open Font License 1.1

```text
SIL OPEN FONT LICENSE Version 1.1 - 26 February 2007

PREAMBLE
The goals of the Open Font License (OFL) are to stimulate worldwide
development of collaborative font projects, to support the font creation
efforts of academic and linguistic communities, and to provide a free and
open framework in which fonts may be shared and improved in partnership
with others.

The OFL allows the licensed fonts to be used, studied, modified and
redistributed freely as long as they are not sold by themselves. The
fonts, including any derivative works, can be bundled, embedded,
redistributed and/or sold with any software provided that any reserved
names are not used by derivative works. The fonts and derivatives,
however, cannot be released under any other type of license. The
requirement for fonts to remain under this license does not apply
to any document created using the fonts or their derivatives.

DEFINITIONS
"Font Software" refers to the set of files released by the Copyright
Holder(s) under this license and clearly marked as such. This may
include source files, build scripts and documentation.

"Reserved Font Name" refers to any names specified as such after the
copyright statement(s).

"Original Version" refers to the collection of Font Software components as
distributed by the Copyright Holder(s).

"Modified Version" refers to any derivative made by adding to, deleting,
or substituting -- in part or in whole -- any of the components of the
Original Version, by changing formats or by porting the Font Software to a
new environment.

"Author" refers to any designer, engineer, programmer, technical
writer or other person who contributed to the Font Software.

PERMISSION & CONDITIONS
Permission is hereby granted, free of charge, to any person obtaining
a copy of the Font Software, to use, study, copy, merge, embed, modify,
redistribute, and sell modified and unmodified copies of the Font
Software, subject to the following conditions:

1) Neither the Font Software nor any of its individual components,
in Original or Modified Versions, may be sold by itself.

2) Original or Modified Versions of the Font Software may be bundled,
redistributed and/or sold with any software, provided that each copy
contains the above copyright notice and this license. These can be
included either as stand-alone text files, human-readable headers or
in the appropriate machine-readable metadata fields within text or
binary files as long as those fields can be easily viewed by the user.

3) No Modified Version of the Font Software may use the Reserved Font
Name(s) unless explicit written permission is granted by the Copyright
Holder. This restriction only applies to the primary font name as
presented to the users.

4) The name(s) of the Copyright Holder(s) or the Author(s) of the Font
Software shall not be used to endorse or promote products derived from
this Font Software without specific prior written permission.

5) The Font Software, modified or unmodified, in part or in whole,
must be distributed entirely under this license, and must not be
distributed under any other license. The requirement for fonts to
remain under this license does not apply to any document created
using the Font Software.

TERMINATION
This license becomes null and void if any of the above conditions are
not met.

DISCLAIMER
THE FONT SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO ANY WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT
OF COPYRIGHT, PATENT, TRADEMARK, OR OTHER RIGHT. IN NO EVENT SHALL THE
COPYRIGHT HOLDER BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY,
INCLUDING ANY GENERAL, SPECIAL, INDIRECT, INCIDENTAL, SPECIAL, OR
CONSEQUENTIAL DAMAGES, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE USE OR
INABILITY TO USE THE FONT SOFTWARE OR FROM OTHER DEALINGS IN THE FONT
SOFTWARE.
```

## Rust crate dependencies

Direct and transitive Rust dependencies are declared in `Cargo.toml` and pinned in `Cargo.lock`, each under its own open-source licence as published on crates.io.
