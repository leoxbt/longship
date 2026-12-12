# Security Policy

## Reporting a vulnerability

**Do not open a public issue or pull request for a security vulnerability.**

Report security issues privately through GitHub Private Vulnerability Reporting on this repository:

- Direct link: https://github.com/leoxbt/longship/security/advisories/new
- Or from the repository page on GitHub: **Security → Advisories → Report a vulnerability**

Private advisories keep details restricted to the maintainer and the reporter until a fix and disclosure plan are ready.

## What to include

A useful report gives enough detail to reproduce and assess impact:

- Affected version or commit SHA.
- Clear reproduction steps, inputs, or a proof of concept.
- Which security or privacy boundary is affected and what an attacker or observer gains.
- Any suggested fix or mitigation, if you have one.

Avoid including real xpubs, addresses, transaction IDs, or vault passphrases in reports.

## What to expect

- **Acknowledgement:** Best-effort acknowledgement within 3 business days, with an initial assessment of severity and next steps.
- **Updates:** Status updates as the issue is investigated and patched.
- **Coordinated disclosure:** Please allow reasonable time to develop, verify, and publish a fix before disclosing publicly. Credit will be given in the advisory if you want it.

## Scope

Security reports are most valuable on:

- **Watch-only and signing boundaries:** Anything that could trick a signer into signing unintended inputs, outputs, amounts, fees, `nLockTime`, or sighash flags, or bypass signed-transaction verification before recording.
- **Vault storage and erasure:** SQLCipher encryption, Argon2id key derivation, `.resume` key handling, plaintext leakage to disk (such as SQLite WAL or temp files), or `secure-erase` failures.
- **Network and broadcast isolation:** Clearnet leaks when Tor is configured, unintended fallback from the broadcast pool to a local read node, Tor circuit reuse across sends, or authentication bypasses on the local HTTP API (`X-Longship-Token`) and browser CSP.
- **Hardware-wallet integration:** Issues in USB Trezor signing (`crates/trezor`) or the browser WebUSB `bhwi` WebAssembly module (`crates/server/assets/hw/`).

## Out of scope

- **Documented on-chain privacy limits:** Timing and amount variation is not CoinJoin and does not provide cryptographic anonymity. Behaviour and observer capabilities already described in [docs/privacy.md](docs/privacy.md) are known limits, not vulnerabilities.
- **Compromised local host:** longship is a local application that relies on the host OS, browser, and hardware signer for execution integrity.
