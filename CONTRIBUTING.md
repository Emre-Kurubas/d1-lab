# Contributing

How the four of us work on `d1-lab`. Change this file through a PR, like anything else.

## Roles

| Role | Owns | Person |
|---|---|---|
| A | `services/collector/`, `fixtures/`, lab hardware | _TBD_ |
| B | `services/mcp-server/`, `services/audit/`, `tools/` | @Emre-Kurubas |
| C | `services/ahp-host/` | _TBD_ |
| D | `services/panel/`, `tests/e2e/` | _TBD_ |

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

## Weekly integration

Once a week (the slot is set in SCRUM-24) we run `docker compose up` together and fix whatever breaks. Ownership of the compose file and the e2e tests rotates:

| Week of | Owner |
|---|---|
| _TBD_ | |
