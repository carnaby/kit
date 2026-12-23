# kit

Public monorepo of shared npm packages `@carnaby/*` for the author's applications (TypeScript, Node). Each package has
its own version and is released on its own. First packages: `@carnaby/safe-fetch` (HTTP client with SSRF protection)
and `@carnaby/vault` (encrypted secrets bound to their target).

## Rules

- **Public repo.** Git never gets infrastructure details (machine names, IPs, server paths, networks, backups), client
  names, private projects or a private e-mail address. Commit only with the GitHub noreply address; never change the
  git identity. Briefs, designs, plans and the handoff live in `docs/` (outside git, kept in Tabula).
- **English only** for everything in the repo: code, comments, error messages, READMEs, changesets, commit messages.
  The private files in `docs/` may be in Slovak.
- **CI only on GitHub-hosted runners** (`ubuntu-latest`), never self-hosted: a pull request from someone else's fork
  would run their code on our own machine.
- **Security code:** every change comes with a test that fails without it. Before a release, two independent reviews
  by different models with the same prompt; only the author may reduce this to one for a small additive change.
- Releasing a package, creating the GitHub repo, changing its visibility and publishing to npm only with the author's
  consent.

## Handoff state (read at session start)
- Handoff state (gitignored, kept in Tabula): `docs/handoff/kit-agent.md`
- Agent knowledge (gitignored, kept in Tabula): `docs/agents/kit-agent.md` (role, sources, decisions in force, silent
  traps). Read it too before your first answer; on the web `read_file` it from Tabula.

The last session's handoff is imported below (it is written in Slovak). Read it before answering anything, continue
from its "Pokračuj tu" (continue here) section (offer it when the user gives no other task) and check its
"Overený stav" (verified state) against reality before relying on it.

@docs/handoff/kit-agent.md

If the import above is empty (Claude Code on the web, a fresh clone), the file is not on disk: before anything else
call `recall` for `kit` with `include_state: true`, which returns it.

## Memory (Tabula)
Tabula keeps this project's files that are not in git (handoff state, private specs and plans) and the global rules
that apply to every project. This project's Tabula project is `kit`; `.tabula.json` says which untracked files
are synced.
- At session start call `recall` for `kit` and follow the global rules. With the files on disk (the
  SessionStart hook ran `tabula pull`) pass `include_state: false`.
- Without the `tabula` command (Claude Code on the web, claude.ai): read synced files with `read_file` and save every
  new or changed one (spec, plan, `progress.md`, handoff state) with `write_file`.
- At handoff run `tabula push` after writing the state file.
- Never write project memories. Add a global rule only when the user explicitly asks.
