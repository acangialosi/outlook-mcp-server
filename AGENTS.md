# Application boundary

## Common rules

These rules are the same in all of the owner's code projects. The sections below may be stricter.

### Delivery
- Work on a feature branch and deliver through a pull request. Never push to `main`.
- Keep the change focused and preserve unrelated work.
- Add or update tests when behavior changes. Never weaken, skip or delete a test to make a check pass.
- Report only the checks you ran, and say what you did not. If you are blocked, name the blocker.
- Never commit secrets, credentials or personal data.

### Code review
- Iterate in draft. Mark the pull request ready before expecting a Copilot review, then wait for its review
  of the latest commit. If none arrives, say so.
- Check every comment against the code. Do not apply suggestions blindly.
- Fix valid findings. For a rejected finding, reply with the reason.
- Resolve a thread only after the fix is pushed or the reason is posted. Leave it open if the owner must decide.
- Never approve your own work or bypass branch protection.

### Merging
- Merge only when checks pass, the latest commit is reviewed, threads are resolved and the merge rule below allows it.
- Always get the owner's confirmation before merging changes to workflows, Dependabot, agent instructions,
  security tooling, deploy or release code, or code that handles tokens or secrets.

## This repository

**Merge rule:** an implementation request includes merging; don't wait to be asked. Sensitive changes above still need confirmation.

- This repository contains application source, tests, runtime contract and generic security automation.
- The application repository is public with owner approval. Keep all contributions suitable for public
  source; changes to visibility still require explicit owner approval.
- This repository holds application source only; never add infrastructure, production identities,
  endpoints, secrets or operational records here.
- Never reference non-public repositories, systems, workflows, issues or schedules (names, numbers, timings)
  in code, comments, documentation, commit messages or PR text; make each stand alone. The hygiene gate
  checks files, history and PR text, but it is a backstop, not a substitute for care.
- Use a feature branch. Respect explicit commit/push/merge stopping points and security review gates.
- Preserve behavior, Graph grants and consent safeguards unless a change is explicitly requested.
- From a fresh checkout, run `npm ci` then `npm test`; synthetic tests need no `.env`, tenant, mailbox
  or credentials. Run the security gates; report actual results and blockers, never assumed passes.
- For scanner maintenance, also run the credential-free Python stdlib tests documented in README.
- See [.github/copilot-instructions.md](.github/copilot-instructions.md) for implementation acceptance.
