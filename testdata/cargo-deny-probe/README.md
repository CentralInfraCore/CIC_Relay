# cargo-deny gate probe

Two crates that differ only in the version of one dependency. The `rust` job runs the repository's `deny.toml` on both:

- `yanked` pins `pin-project-lite 0.2.17`, withdrawn from crates.io on 2026-12-02; `yanked = "deny"` must make the check **fail**.
- `control` pins `0.2.19`; the same check must **pass**, so the failure above cannot come from the probe itself.

A failed exit is not enough: the job also runs the pinned cargo-deny release with `--format json` and
`scripts/cargo_deny_probe_reason.py` requires that every error is `yanked` for `pin-project-lite 0.2.17`.

A pull request run checks the merge result with its base, not the head of the branch alone. To see what the gate saw, merge first.

Dependency updaters must not touch these two crates.
