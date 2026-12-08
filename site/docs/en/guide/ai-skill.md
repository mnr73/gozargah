# AI agent skill

`skills/gozargah/SKILL.md` is a skill for coding agents (Claude Code, Codex, Cursor, Hermes, …). It teaches an agent to
drive Gozargah through the `gzg` command line safely. It is plain Markdown with no tool names, so every agent can use it.

## Install it

Copy the folder `skills/gozargah/` into your agent's skills directory, or link to the raw file:

```text
https://raw.githubusercontent.com/mnr73/gozargah/main/skills/gozargah/SKILL.md
```

| Agent | Where |
|---|---|
| Claude Code | `~/.claude/skills/gozargah/SKILL.md` (or `.claude/skills/` in a project) |
| Hermes | `~/.hermes/skills/gozargah/SKILL.md` |
| Others | wherever the agent loads skills from, or paste the file into its instructions |

## What it covers

- **Safety first.** `gzg enable` changes the firewall of the whole machine, so the agent is told never to run it
  unprompted, to put the proxy program on the bypass list first, to arm a timer on remote servers, and where the
  emergency undo is. Everything else (rules, `status`, `why`, `--dry-run`) is safe.
- **Reading the output.** `--json` goes before the subcommand and applies to reading commands; changing commands print one
  plain line whose last word is the new id; failures exit 1 with `Error:` on stderr.
- **Jobs:** add a proxy, make rules and matchers, import a list (always `--dry-run` first), virtual profiles, profiles,
  capture on and off, explaining a connection with `conns` and `why`, security switches and DNS, the remote sign-in.
- **Traps:** `bypass` replaces the list, a dead proxy blocks, the kill switch needs `ipv6 = block`, domain rules need a
  known name, `unknown` in a leak test is not a pass, and secrets are never pasted into the chat.

## It is tested

`crates/gozargahd/tests/e2e-skill.sh` (run by `scripts/run-all-tests.sh`) extracts every `gzg` command written in the skill
and asks the real CLI to accept it, checks the flags it names, and runs each behaviour it states against a real daemon in
a private network namespace. Renaming a command in the skill makes the test fail. (A claim written only in prose that no
test touches, such as the advice to ask before running `sudo`, is not checked.)
