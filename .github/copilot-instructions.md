# Public implementation workflow

Follow [AGENTS.md](../AGENTS.md). Work on a feature branch, keep each change focused, and describe
acceptance criteria, validation and runtime-contract impact in the pull request. Never change visibility
without explicit owner approval. Do not commit or push when an approval gate or stopping point applies.
This application repository is public with owner approval.

## Application and security acceptance

- `npm test` builds TypeScript and runs fake-Entra/Graph end-to-end, runtime-contract and hygiene tests.
  A fresh checkout needs `npm ci` first, but no `.env`, live tenant, mailbox or credentials for tests.
  Tests must model real Graph URL shapes; never weaken assertions to pass a change.
- Scanner-maintenance changes also require the Python stdlib updater/proposal regression tests
  documented in README; these use mocks/local Git fixtures without network or credentials.
- CI requires `test`, `docker`, and `security`. Security includes npm audit (moderate or higher),
  gitleaks across all refs/history/commit messages, Semgrep, and planted-problem self-tests.
- Gitleaks exceptions belong only in `.gitleaks.toml`: exact reviewed public values, never broad patterns.
- Every changed mail write also updates server instructions in `src/tools.ts`, consent text in
  `src/oauth.ts`, the README tool table and consent-page tests.
- Graph URLs use the fixed Graph base and validated, encoded identifiers. Paging must stay in the
  original collection. Do not relax authentication, authorization, scope or write safeguards.
- Keep secrets, non-synthetic personal email, operational endpoints/IDs, deployment files and artifacts
  out of source, documentation and history. Hygiene is an additional heuristic, not publication approval.
- Commit messages, PR titles/descriptions, comments and docs must stand alone: no references to non-public
  repositories, systems, workflows, issues or schedules. CI rejects known patterns in files, history and PR text.

## Runtime-contract assessment

`runtime-contract.json` is the versioned runtime contract. Assess changes to ports, routes, environment,
storage/encryption, Graph scopes, grants and container behavior in every PR. Graph scope changes require
a grant-version bump and compatible contract/test updates so users re-consent. Breaking contract changes
require explicit owner review, not silent edits to schema version 1 compatibility.

This repository must not hold infrastructure, credentials or production authority.
Application CI only tests and builds.

Before delivery, resolve review findings against the latest candidate and obtain the required security
clearance. Document missing tools or network restrictions rather than claiming checks passed.
