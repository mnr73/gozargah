# Instructions for the agent continuing Gozargah

You are continuing a project planned in a previous session. Everything you need is in this repo; do not assume context beyond it.

## Read first (in order)
1. `docs/AGENT-MAP.md` (the doc map; the public README.md is for users)
2. `docs/01-scope-and-decisions.md` — hard decisions. Do NOT re-open them without asking the owner.
3. `docs/02-architecture.md`, `docs/04-security-model.md`
4. `docs/ROADMAP.md` — find the current phase, then read that phase file in `docs/phases/`.

## Working rules
- **Language:** the owner (mnr) writes Persian. Reply in Persian. Code, identifiers, commit-style text and code comments in English. Docs in this repo may be Persian.
- **One phase at a time.** Finish the phase's exit criteria (with real command output as evidence) before starting the next. Update the checkboxes in `docs/ROADMAP.md` and add a short "Results / findings" section at the end of the phase file when done.
- **If an experiment disproves an assumption** in these docs, write the finding into the phase file and update `02-architecture.md`; then tell the owner. Don't silently work around it.
- **Never fake results.** If something can't be tested on this machine (no root, no VM), say so.
- **The owner commits himself.** Don't run `git commit`/`push` unless asked. `git init` is fine if missing.
- **Ask before** adding big dependencies or changing stack choices listed in `02-architecture.md`.

## Safety while developing networking code (IMPORTANT)
The host is the owner's daily machine and it reaches the internet through v2rayN on `127.0.0.1:10808` (SOCKS5). Breaking nftables/routing can cut his connection.
- Prefer testing inside a **network namespace** or a VM (see phase 0 for the netns recipe).
- On the host, all rules live in **one dedicated table** `inet gozargah` and policy-routing uses a dedicated table/priority; cleanup = `sudo nft delete table inet gozargah` + remove the `ip rule`s. Keep `scripts/panic-reset.sh` working at all times.
- When applying experimental host rules, use an auto-revert timer (e.g. `sudo sh -c 'sleep 120; scripts/panic-reset.sh' &`) until the rules are proven.
- Never touch other tables (firewalld/ufw/docker tables). Docker is running on this host.
- The upstream proxy process (v2rayN's xray/sing-box core) must be **excluded** from capture, otherwise you create a routing loop.

## Product principles (from the brief — non-negotiable)
- "Never show a security feature as active unless its actual system-level state has been verified."
- "Never silently bypass a configured proxy or security policy." → proxy down = traffic for that route is **blocked (fail-closed)**, never sent direct.
- Progressive disclosure: simple by default, advanced options hidden behind "Advanced".

## Code style
- Rust: `cargo fmt`, `cargo clippy -- -D warnings`, `tracing` for logs, `anyhow` in binaries / `thiserror` in libs.
- Vue (later phases), matching the owner's other projects: Vue 3 `<script setup lang="ts">`, **double quotes, 4-space indent, sorted imports**, all icons re-exported from one module (e.g. `src/icons.ts`), **no auto-import plugins**, prefer generic components with **slots** over components with baked-in buttons/props.
- Keep files small and modular; the core must stay usable headless (no GUI deps in core crates).

## How to run things (verified in phase 1)
- Everything safe to run without touching the host: `scripts/run-all-tests.sh` (unit tests + lab e2e + phase-0 regression). Expect `## failed suites: 0`.
- Unit tests only: `scripts/test.sh [cargo test args]` (runs inside a user+net namespace: `SO_MARK`/`IP_TRANSPARENT` need CAP_NET_ADMIN, plain `cargo test` fails with EPERM on those).
- One e2e suite: `GZG_LOG_DIR=$TMPDIR/x scripts/netns-lab.sh crates/gozargahd/tests/e2e.sh` (set `GZG_SOCKS_OPTS=noudp` for the no-UDP upstream variant of `e2e-udp.sh`).
- Lint: `cargo fmt --all` and `cargo clippy --offline --all-targets -- -D warnings`. Build is `--offline` (registry is cached); for downloads use the local proxy `socks5h://127.0.0.1:10808` but never leave `ALL_PROXY` exported in the shell you run the lab from (the lab also unsets it).
- Safety filter notes: `pkill -f <python script>` is blocked by the tooling (kills the interpreter); kill by PID (`$SOCKS_PID`, `$DOH_PID` are exported by the lab). Do not combine `pkill -f` with a pattern that also matches the shell command itself.
- A test that checks "0 packets/0 leaks" must first prove the sniffer works (print a positive counter). tcpdump needs `-Z root` inside the lab.
- Per-phase routine (same as the owner's other projects): build the phase, run lint + all tests, tick the phase in `docs/ROADMAP.md`, write "Results / findings" with a **Verified / NOT verified** list, `git add -A` (never commit), report once in short Persian, wait for him to commit before starting the next phase.
- Lessons: a unit test that passes for the wrong reason is worse than none (the UDP `sock_diag` bug passed a pid-only assertion because both sockets lived in one process: compare inode / content, not just "something found").
- Phase 2 additions: `crates/gozargahd/tests/e2e-dns.sh`, `e2e-dns-proxy.sh`, `e2e-netchange.sh` (real TLS DoH server + lab CA in `spike/lab/`, `$CERTS`, `$DOHTLS_PID`). Every "0 leaks" assertion is paired with a positive control, and the DNS leak test has a NEGATIVE control (delete the redirect rule, it must FAIL).
- Never trust a green test you have not seen fail: for the resolver-reply bug the regression test was verified by re-introducing the bug (25/25 lost) and then fixing it.
- Sockets that answer clients (DNS listeners, TPROXY listener) must carry `BYPASS_MARK`, or replies to non-LAN addresses are captured.
- Keep `cargo fmt` in mind before any scripted edit: use `read_file`+`patch`, or regex with an assert.

## HTTP API (phase 3)
- Crate `crates/gozargah-api`; spec `api/openapi.yaml` is the single source of truth, `scripts/gen-api-types.sh` makes `api/schema.d.ts`.
  Adding a route = router + spec. A unit test fails when the router and the spec list different paths; `scripts/api-contract-test.py` fails when a response no longer matches its schema (add the new call there).
- Run lab tests: `scripts/test.sh -p gozargah-api` (unit + integration), `scripts/run-all-tests.sh` (includes `e2e-api.sh`).
- Daemon env: `GOZARGAH_API_SOCKET` (default next to the control socket), `GOZARGAH_API_LISTEN=127.0.0.1:7878`, `GOZARGAH_API_TLS=addr:port`,
  `GOZARGAH_API_TLS_NAMES`, `GOZARGAH_API_CERT/KEY`, `GOZARGAH_UI_DIR`, `GOZARGAH_API_ORIGINS`, `GOZARGAH_AUTH` (auth.json).
- First password: `gzg auth set-password` (Unix socket only). TOTP: `gzg auth totp-enroll` then `totp-confirm <code>`.
- Never return `Proxy.auth.pass` from the API (use `ProxyView`); never add an endpoint that takes a shell command or a raw nft string.
