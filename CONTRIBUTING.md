# Contributing

Reports from real houses help most: what KALE called an attack that was none, and what it missed. There is an issue form for exactly that. Bug reports, translations, documentation and code are welcome too. For anything larger than a fix, open an issue first, so that nobody writes something that cannot be merged.

## Set up

You need Rust (`rust-toolchain.toml` picks the version), [Bun](https://bun.sh) and, for some tests, Docker.

```bash
git clone https://github.com/microbiorna/kale-brain.git && cd kale-brain
./scripts/dev-up.sh
```

The simulated house opens at <http://127.0.0.1:5253>.

## Before you open a pull request

```bash
cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace
```

```bash
cd apps/dashboard && bun run typecheck && bun run lint && bun run test
```

`./scripts/verify-all.sh` runs everything, including firewall tests on a real kernel and the panel in Chromium.

## What matters here

- **Nothing leaves the house.** Every outgoing connection goes through `crates/kale-egress`. The panel loads nothing from other servers.
- **The simulator produces signals, never alarms.** It sends packets, messages and pictures; whether they add up to something is for the detectors to find out.
- **A block ends by itself and never reaches a protected device.** Anything that touches `crates/kale-net/src/quarantine.rs` needs a test for both.
- **New weights need a reason** and the long run: `cargo test --release -p kale-sim --test scenarios soak -- --ignored`.
- **Time is the time of the event** (`Timestamp`). The wall clock is read at the edges only, which keeps the simulation repeatable.
- **No `unsafe`, and no `unwrap()` outside of tests.**
- **Two languages.** Texts on screen are in `apps/dashboard/src/i18n.ts`, in Turkish and English. The two READMEs and the two guides change together.
- **No real data** in code, tests, commits or screenshots: no addresses, no names, no pictures of people.

## License

By contributing you agree that your work is published under the [AGPL-3.0-or-later](LICENSE), like the rest of KALE-BRAIN.
