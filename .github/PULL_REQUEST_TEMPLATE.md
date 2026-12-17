## Summary

<!-- What does this PR change, and why? -->

## Related issue

<!-- Closes #123, or "N/A" -->

## Test plan

<!-- How did you verify this? Include commands run and their output where relevant. -->

- [ ] `ruff check .` passes
- [ ] `python -m pytest` passes
- [ ] `pyright` has no *new* errors vs. `main` (CI runs it but doesn't block on it yet — see the TODO in `.github/workflows/ci.yml`)
- [ ] Added/updated tests for the change
- [ ] Updated `CHANGELOG.md` under `[Unreleased]` (if user-facing)
- [ ] New or changed outbound calls (HTTP, DNS, SDK): timeout, capped retries with backoff and jitter, `Retry-After` honoured, and the worst case in calls per minute stated above (or N/A)
- [ ] Updated docs under `docs/` (if applicable)
