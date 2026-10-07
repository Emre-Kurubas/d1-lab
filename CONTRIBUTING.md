# Contributing

How the four of us work on `d1-lab`. Change this file through a PR, like anything else.

## Roles

| Role | Owns | Person |
|---|---|---|
| A | `services/collector/`, `fixtures/`, lab hardware | @sertaac |
| B | `services/mcp-server/`, `services/audit/`, `tools/` | @Emre-Kurubas |
| C | `services/ahp-host/` | @Sharcano |
| D | `services/panel/`, `tests/e2e/` | @CElt16 |

`contracts/`, `docker-compose.yml` and `.github/` belong to everyone. In Jira, filter by the `role-A` … `role-D` and `role-team` labels.

## Flow: Jira ticket → branch → PR → merge

1. Pick a ticket from the current sprint and move it to **In Progress**.
2. Branch from `main`, named after the ticket: `SCRUM-42-canary-suite`.
3. Commit as often as you like; the PR is squashed on merge.
4. Open a PR whose title starts with the key, e.g. `SCRUM-42 Canary suite for all event kinds`, and fill in the template. Move the ticket to **In Review**.
5. A teammate other than you reviews it. CODEOWNERS requests the folder's owner automatically, but anyone can approve.
6. Once CI is green and the PR is approved, the author squash-merges it and moves the ticket to **Done**.

Keep PRs small: one ticket, ideally under ~400 changed lines.

## Review rules

- Every change to `main` goes through a PR with **1 approval from someone other than the author**.
- New commits after an approval need a fresh approval.
- All CI checks must pass: `unit`, `typescript (ahp-host)`, `typescript (panel)`, `e2e`.
- Resolve every review comment before merging.
- Reviewers answer within **24 hours on weekdays**. Stuck? Ask in #pr-reviews.
- For a change to `contracts/`, tag all three teammates and wait until everyone has looked (README rule 1).

GitHub only enforces these rules on a private repo once the owner has GitHub Pro (free with the Student Developer Pack). Until then they're a team agreement. After that, `bash .github/scripts/protect-main.sh` turns them on.

## Definition of Done

A ticket is done when:

- [ ] its PR is merged to `main` (approved, CI green)
- [ ] tests were added or updated for the change, and the canary tests still pass
- [ ] `contracts/` and the docs are updated if behaviour changed
- [ ] every acceptance criterion in the Jira ticket is met
- [ ] no real lab data went anywhere (see below)

## Data rules (report §2, D1-COM-09)

- Real lab telemetry, logs, board photos, serial numbers, MAC/IP/SSID, tokens and passwords **never** go into git, CI, Slack, Jira, screenshots or any AI/LLM tool.
- Tests and demos use synthetic fixtures only.
- Real data stays local with no backup. If your clone sits in a cloud-synced folder (OneDrive, Google Drive, iCloud), keep real data outside it, because `lab-data/` would be uploaded.

## Adding a service

Split out a new service when a piece needs a different trust level from the existing ones. For example, anything that can act on a device must stay apart from the read-only path. If it only adds a feature to an existing part, make it a module there instead. Tools that build results tables belong in `tools/`, not in a service.

1. **Decide first.** Write a decision record: copy `docs/decisions/0000-template.md`. If the service triggers any D1-2 change (template list, report §D1-2), it's a scope change. Don't build it until the decision is approved.
2. **Contract before code.** Define its interface in `contracts/` and get all four reviews (README rule 1).
3. **Scaffold** `services/<name>/` with a Dockerfile, a `HEALTHCHECK` and tests.
4. **Wire it into `docker-compose.yml`.** Every connection it's allowed to make gets its own `internal: true` network. A shared network is two-way, so the service listens only on the network its callers use (read `HOST`, as `mcp-server` does).
5. **Test the boundaries.** Add rows to `tests/e2e/test_isolation.py` for what it may reach (a positive control) and what it must not.
6. **Audit.** If it handles events or decisions, it writes to audit with correlation ids and the schema/redaction/policy versions. Never raw payloads.
7. **Register it.** Add it to CODEOWNERS, to CI (Python unit tests go in `tests/unit/`, which CI already runs; a TypeScript service joins the `typescript` matrix in `.github/workflows/ci.yml`), to the README service table, and to a Jira epic.

## Weekly integration

Once a week (the slot is set in SCRUM-24) we run `docker compose up` together and fix whatever breaks. Ownership of the compose file and the e2e tests rotates:

| Week of | Owner |
|---|---|
| _TBD_ | |
