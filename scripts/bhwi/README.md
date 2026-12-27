# bhwi patches — Trezor over WebUSB, the Safe 7's THP, a Ledger under any name, no root key request, and no false path warning

What longship adds on top of [wizardsardine/bhwi](https://github.com/wizardsardine/bhwi) at
the commit pinned in `../build-bhwi-wasm.sh` (`BHWI_REV`), carried here until merged
upstream. `build-bhwi-wasm.sh` applies the patches in order with `git am` and builds
`crates/server/assets/hw/`.

- `0001-bhwi-wasm-trezor-over-webusb.patch` — Trezor (codec v1) over WebUSB for
  `bhwi-wasm`; host passphrase; passphrase toggle; richer `get_info` (D59–D64).
- `0002-bhwi-trezor-host-protocol-safe-7.patch` — THP, the protocol of the Trezor Safe 7
  (D91). Depends on 0001. Its commit message is its description; the PR body is below.
- `0003-bhwi-wasm-ledger-any-product-name.patch` — `connect_ledger` no longer tests the WebHID
  product name. It passes `""` where it passed `"Ledger"`; `get_webhid_device` tests
  `product_name().contains(name)`, which is true for every name then. The names in Ledger's own
  source (`Nano X`, `Stax`, …) do not contain `Ledger`. The picker's vendor id filter (0x2c97) is
  unchanged, and Coldcard and BitBox02 keep their name tests. Applies after 0001 and 0002 but
  uses nothing from them. `../hw-wasm-check.mjs` pins all of this.
- `0004-bhwi-trezor-fingerprint-from-an-account-key.patch` — a Trezor is no longer asked for its
  root key. `SignTx` (before every signature) and `GetMasterFingerprint` sent `GetPublicKey` with
  an empty path, only to learn the master fingerprint. Trezor firmware 2.13.1 and later makes the
  user confirm a warning before it exports that key ("A quantum computer could use this public key
  to reveal all keys derived from it."). Both commands now ask for `m/84'/0'/0'` (`m/84'/1'/0'` off
  mainnet) and read the reply's `root_fingerprint`. A reply without it (old firmware) is followed
  by the old request at the empty path. Applies after 0001–0003 and uses nothing from them: it
  also applies at `BHWI_REV` alone, and the library's Trezor tests pass there (2026-12-18).
  `../hw-wasm-check.mjs` pins the requests the built module sends. Not seen on a device.
- `0005-bhwi-trezor-account-key-label-follows-the-path.patch` — `GetXpub` labelled every
  `GetPublicKey` native segwit. When a Trezor shows a key, its firmware compares that label
  (`script_type`) with the path and warns "Wrong derivation path for selected account." when they
  differ, so a right path at 44', 49' or 86' got a false warning. The label now follows the purpose:
  44' legacy, 49' nested segwit, 86' Taproot, anything else native segwit as before (48' too). The
  key itself is the same. The fingerprint requests of 0004 do not go through `GetXpub`. Applies
  after 0001–0004 and, by `git apply --check`, at `BHWI_REV` alone. `../hw-wasm-check.mjs` pins the
  requests. On a real Trezor Safe 7 a Taproot key was shown without the warning (2026-12-27); 44' and
  49' were not tried on a device (D190).

Rebuilding with 0001 and 0002 alone (2026-12-17, rustc 1.97.1) gave the `.js` and `.wasm` checked
in before 0003, byte for byte, so the build that added 0003 differs from it by that patch only.

Rebuilding with 0001–0003 alone (2026-12-18, rustc 1.97.1, before 0004 was in this directory) gave
the `.js` and `.wasm` checked in before 0004, byte for byte, so the build that added 0004 differs
from it by that patch only. In `bhwi_wasm.js` that build changed eleven `shim_idx` numbers inside
comments and nothing else.

Rebuilding with 0001–0004 alone (2026-12-26, before 0005 was in this directory) gave the `.js` and
`.wasm` checked in before 0005, byte for byte, so the build that added 0005 differs from it by that
patch only. In `bhwi_wasm.js` that build changed eleven `shim_idx` numbers inside comments and
nothing else. A second build with 0005, from a fresh clone in another folder, gave the same two files.

The compiler is the one bhwi pins in its `rust-toolchain.toml` (1.94.0 at `BHWI_REV`). The version
in `BUILD.txt`, and in the two notes above, is what `rustc --version` says in longship's folder.

## Submitting it upstream

No `gh` on the build machine, so by hand:

```
git clone https://github.com/wizardsardine/bhwi && cd bhwi
git checkout <BHWI_REV> -b webusb-trezor
git am <path-to-longship>/scripts/bhwi/0001-*.patch   # 0002-*.patch for the THP PR; 0003-*.patch for the Ledger PR;
                                                      # 0004-*.patch alone for the root key PR;
                                                      # 0005-*.patch alone for the path warning PR
git push <your-fork> webusb-trezor        # then open the PR from the fork
```

## PR description, patch 0001 (paste as the PR body)

**bhwi-wasm: Trezor over WebUSB; host passphrase; passphrase toggle; richer `get_info`; stale-report resync**

Adds Trezor support to `bhwi-wasm`, which so far shipped WebHID (Ledger, Coldcard,
BitBox02) and WebSerial (Jade) transports only.

- `bhwi-wasm/src/webusb.rs` — a `WebUsbDevice` channel: `navigator.usb.requestDevice`
  with vid/pid filters, `open`, `selectConfiguration(1)` when none is active,
  `claimInterface`, interrupt `transferIn(endpoint, 64)` / `transferOut(endpoint, …)`, a
  `disconnect` listener that fires `on_close_cb`, `releaseInterface` + `close`.
  Implements `bhwi_async::transport::Channel`, so it plugs straight into the existing
  `TrezorTransport<C>` v1 framing. Interface 0 / endpoint 1 — the same numbers
  `bhwi-cli`'s native `WebUsbChannel` claims.
- `Device::Trezor(Trezor<TrezorTransport<WebUsbDevice>>)` and
  `Client.connect_trezor(network, on_close_cb, passphrase?)`; the usual `unlock` /
  `get_master_fingerprint` / `get_extended_pubkey` / `sign_psbt` then work unchanged
  (`sign_psbt` passes no `DeviceContext` for Trezor, as the adapter requires).
- `Trezor::set_passphrase` (bhwi-async) and `Client.set_trezor_passphrase` (wasm): supply
  a host passphrase after `unlock`, for a device that asks the host
  (`Info.needs_passphrase_sent`); on-device entry stays the default.
- `Client.toggle_passphrase` exposes the existing `HWI::toggle_passphrase` (Trezor
  `ApplySettings{use_passphrase}`, BitBox02) to JS: flip hidden-wallet protection on the
  device, confirmed on its screen, so a web UI can offer it without a vendor app.
- `Client.get_info` now also returns `initialized`, `label`,
  `on_device_passphrase_entry`, `needs_pin_sent`, `needs_passphrase_sent`, and a new
  `Info.passphrase_protection` (whether hidden-wallet protection is enabled on the
  device — `Some(bool)` from the Trezor adapter, `None` elsewhere), so a UI can explain
  why no passphrase prompt appears.
- `TrezorTransport` (v1 framing) resyncs on stale reports: while waiting for a frame start,
  reports that are not one — leftovers of an exchange nobody finished reading (the host
  gave up mid-reply, the page navigated away, the user answered a device prompt after the
  host was gone) — are dropped, up to 64, instead of failing the next session's first
  exchange with "missing trezor frame magic". Interrupt reports cannot be drained on open
  over WebUSB (transfers have no cancel). Mock-channel unit tests.
- Enables the `trezor` feature on `bhwi` / `bhwi-async` for the wasm build and the
  web-sys `Usb*` bindings (unstable API — the crate already builds with
  `--cfg=web_sys_unstable_apis`). Errors surface the JS `Error.message` rather than a
  `JsValue(…)` debug dump with a stack.

Scope / caveats: Model T, Safe 3/5 and a Model One on firmware ≥ 1.8 (vid `1209`, pid
`53c1`); the HID-only older Model One firmware is not covered (`TrezorTransport<WebHidDevice>`
would be the natural follow-up since `WebHidDevice` already implements `Channel`). No
stale-report drain on open (WebUSB transfers cannot be cancelled and a dangling
`transferIn` would consume the first real reply); a stale report fails the first exchange
on the frame magic instead. Only Chromium-family browsers implement WebUSB, in a secure
context; the device must not be held by Trezor Suite / trezord.

Testing: `cargo fmt` / `cargo clippy --target wasm32-unknown-unknown` clean;
`wasm-bindgen --target web` output exports `connect_trezor`; loaded in headless Chromium the
module initializes and `connect_trezor` reaches `navigator.usb.requestDevice`; on a real
Model T (Chromium, HTTPS), `connect` → `unlock` → `get_master_fingerprint` →
`get_extended_pubkey` with on-device display worked for four account paths. `sign_psbt`,
`toggle_passphrase` and a passphrase wallet on a real device are still to be exercised on
our side. The patch carries no build output (`pkg-web/` is regenerated by the consumer).

## PR description, patch 0002 (paste as the PR body)

**Trezor Host Protocol (THP): Trezor Safe 7 support**

The Safe 7 (T3W1) answers every codec v1 message with `Failure_InvalidProtocol` (17) and
expects THP: channel allocation, a Noise XX handshake, pairing on first contact, encrypted
messages with per-message acknowledgements, sessions created by `ThpCreateNewSession`.

- **Wire layer: Trezor's `trezor-thp` crate** (packets, CRC, alternating bit, Noise) with
  `trezor-noise-rust-crypto` — the code the firmware runs. Eight new crates in the tree.
- `bhwi::trezor::thp` (sans-IO): crypto backend, the pairing/credential/session protobuf
  messages, CPace over X25519 with Elligator 2 (on `crypto-bigint`, already in the tree via
  `k256`), credential lookup (`CredentialStore`), pairing-code check.
- `bhwi_async::transport::trezor::thp::TrezorThpTransport`: a `Transport` under the
  unchanged Trezor interpreter. It takes and returns codec v1 frames and carries them on a
  THP channel. `Initialize` is answered by the transport: open the channel if needed
  (allocation, handshake, code-entry pairing or the connection prompt), create a session
  (passphrase on the device when protection is on, the empty passphrase otherwise), return
  `Features`. Retransmission on trezor-thp's schedule; every received message is
  acknowledged at once.
- `TrezorWire::detect(channel, host)` picks codec v1 or THP from the device's answer to
  `Initialize`. `TimedChannel` (a read with a timeout) joins `Channel`.
- `bhwi-wasm`: `connect_trezor(network, on_close_cb, passphrase, thp)` — `thp` is an options
  object (`on_pairing_code`, `on_prompt`, `credentials`, `on_credential`, `host_name`,
  `app_name`); `trezor_protocol()`. `WebUsbDevice` implements `TimedChannel`; a read that
  timed out is parked on the `USBDevice` object and picked up by the next read.

Scope / caveats: USB only (no BLE); code-entry pairing only (what released firmware
offers); no autoconnect credential is requested; a host-typed passphrase is not offered on
THP; `bhwi-cli` is not wired (it would need a `TimedChannel` for its native USB channel and
a prompt for the code).

Testing: unit tests with trezorlib's and the firmware's CPace vectors, RFC 7748 X25519,
credential lookup, message encodings; `bhwi-async/tests/trezor_thp.rs` runs the transport
against a device built on the device half of `trezor-thp` (first pairing, credential
reconnect, wrong / malformed / cancelled code, refusals on the device, on-device
passphrase, lost packets, timeouts, a forgotten channel, protocol detection) on protocol
2.0 and 2.1. Device and emulator results were recorded in the private design log (D91).

## PR description, patch 0003

Its commit message is the PR body. Upstream `master` (read 2026-12-17) has since made the name
optional but still passes `Some("Ledger")`, so against `master` the change is to pass `None`
there instead. The patch keeps the line breaks as they were; run `cargo fmt` before a PR.

## PR description, patch 0004 (paste as the PR body)

**Trezor: read the master fingerprint from an account key, not the root key**

`GetMasterFingerprint` and `SignTx` send `GetPublicKey` with an empty path, only to learn the
master fingerprint. Since firmware 2.13.1 a Trezor makes the user confirm a warning before it
exports a key at a path shorter than two levels (`paths.validate_xpub_export`, called for every
`GetPublicKey`, with or without `show_display`): "A quantum computer could use this public key to
reveal all keys derived from it." A wallet that signs fifty transactions shows it fifty times.

- Both commands ask for the first native segwit account of the network in use, `m/84'/0'/0'` on
  mainnet and `m/84'/1'/0'` elsewhere, and read `root_fingerprint` from the reply. The firmware
  fills it for a request at any path.
- A reply without `root_fingerprint` is followed by the old request at the empty path, and the
  fingerprint is taken from that reply as before. The account key's own fingerprint is never
  used as the master fingerprint.
- Nothing else in the Trezor code asks at a short path: the PIN prompt asks at `m/44'/1'/0'`,
  and THP carries the interpreter's frames unchanged.

Scope / caveats: the firmware's own list of purposes allowed at one level (`0`, `44`, `48`, …)
would also avoid the warning with `m/0'` or `m/44'`; an account key was chosen because it does not
lean on that list. Legacy (Model One) firmware was not read.

Testing: interpreter unit tests for both commands, on mainnet and on test networks, with and
without `root_fingerprint` in the reply. Not run on a device on our side yet.

The patch applies at `BHWI_REV` without the other three. Upstream `master` was not read for
this one; the two `api::get_public_key(Vec::new(), …)` calls are the whole change.

## PR description, patch 0005

Its commit message is the PR body. Say beside it that firmware from before Taproot support (core
2.4.2 and Model One 1.10.3 were read) refuses a `GetPublicKey` labelled Taproot, where it answered
the native segwit label. Upstream `master` was not read for this one.
