# kit

Verejné monorepo zdieľaných npm balíkov `@carnaby/*` pre aplikácie autora (TypeScript, Node). Každý balík má vlastnú
verziu a vydáva sa samostatne. Prvé balíky: `@carnaby/safe-fetch` (HTTP klient s ochranou pred SSRF) a `@carnaby/vault`
(šifrované tajomstvá viazané na cieľ).

## Pravidlá

- **Verejné repo.** Do gitu nepatria detaily infraštruktúry (mená strojov, IP, cesty na serveroch, siete, zálohy),
  mená klientov ani súkromné projekty, súkromný e-mail. Commity iba s GitHub noreply adresou; identitu gitu nemeň.
  Zadania, návrhy, plány a handoff sú v `docs/` (mimo gitu, v Tabule).
- **CI iba na GitHub-hosted runneroch** (`ubuntu-latest`), nikdy self-hosted: PR z cudzieho forku by na vlastnom stroji
  spustil cudzí kód.
- **Bezpečnostný kód:** každá zmena s testom, ktorý bez nej padá. Recenzia najsilnejším modelom pred vydaním.
- Vydanie balíka, vytvorenie repa na GitHube, zmena viditeľnosti a publikovanie na npm iba so súhlasom autora.

## Handoff state (read at session start)
- Handoff state (gitignored, kept in Tabula): `docs/handoff/kit-agent.md`
- Agent knowledge (gitignored, kept in Tabula): `docs/agents/kit-agent.md` (role, sources, decisions in force, silent
  traps). Read it too before your first answer; on the web `read_file` it from Tabula.

The last session's handoff is imported below. Read it before answering anything, continue from its "Pokračuj tu"
section (offer it when the user gives no other task) and check its "Overený stav" against reality before relying on it.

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
