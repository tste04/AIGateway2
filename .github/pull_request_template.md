# What and why

<!-- What does this pull request change, and which problem does it solve?
     Link the issue if there is one. -->

## Checklist

- [ ] `swift test` and `Scripts/lint.sh` pass locally.
- [ ] No new dependency. Foundation stays the only one.
- [ ] Rule IDs are unchanged (adding new ones is fine) and audit events carry
      no payload.
- [ ] Thresholds stay in the policy, not in a scanner.
- [ ] Behavior changes are covered by tests and listed in `CHANGELOG.md`.
- [ ] If a rule in `docs/architecture.md` changed, that file is updated here.
