# Contracts

These files are the agreement between the five services. **Changing any file here needs approval from all four people** (enforced via `CODEOWNERS`).

| File | Producer | Consumers |
|---|---|---|
| `event.schema.json` | collector | mcp-server, ahp-host, panel, tests |
| `audit-record.schema.json` | every service | audit (validates on write), evaluation scripts |
| `mcp-tools.json` | mcp-server | ahp-host (refuses unknown tools) |

## Rules

- `additionalProperties: false` everywhere. Adding a field to an event is a **scope change** (report §D1-2), not a refactor. It needs a new scope-lock decision, a bumped `schema_version`, and a bumped `redaction_version`.
- `category` is a scaffold addition: the report asks for a "normalized category instead of raw platform error text" but doesn't name the field. Confirm it as a team.
- Bump versions with semver. Services log the versions they ran with in every audit record, so a trial can always be traced to the exact rule set.
