# Agent Instructions

Follow [CONTRIBUTING.md](CONTRIBUTING.md) for testing, linting, and Conventional Commit PR titles. Never edit `CHANGELOG.md`; `release-please` generates it from squash-merged PR titles.

## When to update `UPGRADING.md`

`UPGRADING.md` is for changes that require real migration work from users upgrading between releases—not a second changelog.

### Add an entry only when

- **Breaking changes** (`feat!:`, `fix!:`, or major releases) require users to change working, documented code.
- **New deprecation warnings** are added via `JWT::Deprecations.warning` (`README.md` promises `UPGRADING.md` lists them all). Keep each deprecation to a short bullet under `## Deprecation warnings`.
- **Broad behavior changes** will realistically affect valid production callers (for example, reorganising the error hierarchy or removing a dependency).

### Do not add an entry when

- Fixing bugs, edge cases, or security issues that only affect malformed tokens, invalid inputs, or misused APIs—the `CHANGELOG.md` entry from the PR title is enough.
- Fixing issues in code that has not shipped in a release yet.
- Making internal refactors, doc updates, or test/CI changes.

### Style and reviews

- Keep entries brief and action-oriented: state what changed and what the caller needs to do. Avoid multi-paragraph explanations or references to private/internal APIs.
- When reviewing pull requests, do not ask for `UPGRADING.md` entries on ordinary bug fixes or edge-case hardening.

## Verification

- Run `bundle exec rspec` and `bundle exec rubocop` (0 offenses) before pushing.
- Maintain compatibility with Ruby `>= 2.5` and both OpenSSL 1.1 and 3.x (see `.github/workflows/test.yml`).
