#!/usr/bin/env bash
# Turns on the rules for main (see CONTRIBUTING.md -> Review rules).
# Run once, after the repo owner has GitHub Pro (free with the GitHub Student Developer Pack);
# GitHub Free doesn't enforce rulesets on private repos. Needs the GitHub CLI (gh auth login).
#
#   bash .github/scripts/protect-main.sh              # repo of the current folder
#   bash .github/scripts/protect-main.sh owner/repo
set -euo pipefail

repo="${1:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"

gh api --method POST "repos/$repo/rulesets" --input - <<'JSON'
{
  "name": "main",
  "target": "branch",
  "enforcement": "active",
  "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
  "bypass_actors": [],
  "rules": [
    { "type": "deletion" },
    { "type": "non_fast_forward" },
    {
      "type": "pull_request",
      "parameters": {
        "required_approving_review_count": 1,
        "dismiss_stale_reviews_on_push": true,
        "require_last_push_approval": true,
        "require_code_owner_review": false,
        "required_review_thread_resolution": true
      }
    },
    {
      "type": "required_status_checks",
      "parameters": {
        "strict_required_status_checks_policy": false,
        "required_status_checks": [
          { "context": "unit" },
          { "context": "typescript (ahp-host)" },
          { "context": "typescript (panel)" },
          { "context": "e2e" }
        ]
      }
    }
  ]
}
JSON

echo "Ruleset 'main' is active on $repo."
