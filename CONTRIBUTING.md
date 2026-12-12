# Contributing

**Bug reports and questions are welcome; pull requests are not taken yet.**

longship is in an early public release and is not currently accepting external pull requests. Please do not open a PR expecting it to be reviewed or merged — open an issue instead so we can discuss the problem or idea without wasted effort.

## Reporting bugs and asking questions

- Use the **Bug report** or **Question** issue templates when opening an issue.
- Before posting sensitive details, strip real xpubs, addresses, transaction IDs, and vault passphrases from logs or screenshots.
- **Never report security vulnerabilities in a public issue.** Use private reporting as described in [SECURITY.md](SECURITY.md).

## Building from source

Prerequisites:

- Rust 1.75+ (stable toolchain via `rustup`).
- For the browser test layers (`smoke` and `states`): Node.js and Playwright (`npm install && npx playwright install chromium`).

Build the binary:

```bash
cargo build -p longship
```

For an optimized release binary (strips debug info, enables LTO):

```bash
cargo build --release -p longship
```

## Running the tests

The hermetic test suite needs no running Bitcoin node or Docker container. Run all four hermetic layers together:

```bash
scripts/test-all.sh
```

Or run one layer at a time:

```bash
scripts/test-all.sh --only lint    # cargo clippy (-D warnings), journal, name, and theme contrast checks
scripts/test-all.sh --only rust    # cargo test --workspace (gated regtest tests skip themselves)
scripts/test-all.sh --only smoke   # browser journey on mocked routes (Playwright)
scripts/test-all.sh --only states  # UI state matrix across screens, states, and widths (Playwright)
```

To run tests for a single workspace crate:

```bash
cargo test -p planner
```

## Licence

longship is dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.
