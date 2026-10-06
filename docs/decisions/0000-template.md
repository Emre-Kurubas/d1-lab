<!--
Copy to docs/decisions/NNNN-short-title.md (next free number) and fill in every section.
Sections follow the report's change record (§6.3). Once a record is approved, don't edit it;
write a new one that supersedes it, so the decision history stays traceable.
-->

# NNNN: <decision title>

- **Date:** YYYY-MM-DD
- **Status:** proposed | approved | rejected | deferred | superseded by NNNN
- **Jira:** SCRUM-
- **D1-2 scope change?** yes / no. It's yes if any trigger below applies; then nothing is built or run until this record is approved.

## D1-2 change triggers (report §D1-2)

- [ ] Different device or device family
- [ ] Different firmware/provenance or boot/recovery behaviour
- [ ] New network/RF boundary or third-party infrastructure
- [ ] New telemetry field
- [ ] A tool, command, write or state change that has an effect
- [ ] Change to the AHP host, adapter or transport
- [ ] Change to a metric or stop criterion
- [ ] Any transfer to an external LLM, SaaS or cloud service

## Reason for the change

Which research question or finding makes the current boundary insufficient?

## Old and new boundary

What changes: data fields, target, interface, topology, action type, external transfer.

## Impact

Security, privacy, ethics/law, time/budget, and whether anything becomes irreversible.

## Authority

Who approves: target owner, advisor/institution, and the ethics/legal review if needed. Reference the approval; don't put personal data in the repo.

## Accept and stop criteria

How the new boundary is tested, and when we stop or roll back.

## Decision

Approved, rejected, deferred, or a narrower alternative, and why.
