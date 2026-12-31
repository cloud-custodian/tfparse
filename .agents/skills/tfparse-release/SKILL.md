---
name: tfparse-release
description: Use when preparing a new tfparse release, pulling a newer upstream aquasecurity/trivy release into the cloud-custodian/trivy fork, bumping the trivy pin in gotfparse/go.mod, or updating tfparse dependencies ahead of a release.
---

# tfparse release

tfparse pins a **fork** of trivy (`cloud-custodian/trivy`) through a `replace`
in `gotfparse/go.mod`. A release touches two repos: the fork gets an upstream
merge PR, and tfparse gets a release PR that pins the result.

The mechanical steps are `just` recipes. This skill covers the order and the
judgment calls. Run `just --list` to see the recipes. The trivy and
cloud-custodian checkouts default to sibling directories; override them with
`TRIVY_DIR`, `TRIVY_WORKTREES` and `C7N_DIR`. Set `TRIVY_BRANCH_PREFIX`
(default `chore`) to match the maintainer's branch naming. Copy the prefix
from `git -C ../trivy branch -r | grep merge-upstream`, e.g. `ajk/chore`.
The Python recipes need [uv](https://docs.astral.sh/uv/). They create `.venv`
and replace it if a system Python upgrade broke it. Do not activate `.venv` or
call `pip` yourself: use the recipes, or `uv run --no-project --python .venv <command>`.
Below, `../trivy` means the trivy clone; use `$TRIVY_DIR` instead if it is set.

## Hard rules

- **Push only with an explicit refspec.** `push.default=upstream` can be set
  globally, and new branches track `main`, so `git push` or
  `git push -u origin <branch>` pushes straight to `main`. This applies to
  both repos. For the fork, use `just trivy-push-merge`. For tfparse, use
  `git push <your-fork-remote> HEAD:refs/heads/<branch>`.
- **Pin by SHA, not branch name.** Go rejects branch names that contain `/`.
- **Never commit a filesystem `replace`** (`trivy-use-merge`, `use-local-trivy`) in `go.mod`.
- **Never merge PRs.**
- **Ask the user first** before: changing fork code beyond conflict
  resolution, pushing to the fork, and opening each PR.

## Flow

| Step | Commands |
|---|---|
| 1. Pick versions | `just trivy-eligible-tag` → TAG, `just trivy-fork-base` → BASE |
| 2. Merge locally | `just trivy-merge-upstream TAG`, resolve, `just trivy-test-merge TAG` |
| 3. Validate in tfparse | snapshot, `trivy-use-merge TAG`, `release-prep`, diff, `test-left` |
| 4. Fix loop | fix in fork worktree or tfparse, repeat step 3 checks |
| 5. Publish fork | `just trivy-push-merge TAG`, fork PR, `just use-pinned-trivy <SHA>` |
| 6. Notes + version | upstream notes, `just bump-version` |
| 7. tfparse PR | commit, push with refspec, PR |

The four recipes that take the merge TAG (`trivy-merge-upstream`,
`trivy-test-merge`, `trivy-use-merge`, `trivy-push-merge`) default to
`$TRIVY_TAG`. A maintainer can set it once per terminal session, e.g. in fish:
`set -gx TRIVY_TAG (just trivy-eligible-tag)`. Agents: always pass TAG
explicitly, because environment variables do not persist between shell calls.

If TAG == BASE, there is no trivy update. Skip steps 2, 4 (fork part) and 5.
Run step 3 without `trivy-use-merge`.

### 1–2. Merge upstream into a local fork worktree

```bash
just trivy-upstream-changes BASE TAG   # keep the output for step 6
just trivy-carried-patches BASE        # the fork's own patches
just trivy-merge-upstream TAG          # new worktree + branch off origin/main
```

**On conflicts**, resolve in the worktree that the recipe prints. For each
conflicted file, also run `git -C ../trivy diff BASE origin/main -- <file>`:
fork changes can sit inside earlier merge resolutions, not only in carried
patches. Keep upstream's change and the fork's behavior. Commit, and record
one line per file for the fork PR body (what upstream changed, what you kept).

**A clean merge does not prove the patches survived.** Upstream can bypass a
carried patch from a layer above without a conflict. For example, a new
sandbox wrapper can swap the FS before the fork's `Path()` escape hatch runs.
For each carried patch, check that its code path is still reached.

Then run `just trivy-test-merge TAG`.

### 3. Validate tfparse against the worktree

Start a tfparse branch off up-to-date `main`. Find the remote for
`cloud-custodian/tfparse` with `git remote -v`, then, e.g.:
`git fetch upstream && git switch -c releng/next-release upstream/main`.

```bash
just output-snapshot before                  # rebuilds; current pin, before any change
just trivy-use-merge TAG                    # local-only replace; never commit it
just release-prep                            # go + dev deps, rebuild, tests
just output-snapshot after
just output-diff                             # exits 1 when output changed
just test-left                               # rebuilds; c7n-left suite on this checkout
```

If `release-prep` stops at `test`, the dependency updates are already done. Do
not run it again. Still run the snapshot, diff and `test-left` lines: they
show the symptoms that the fix loop uses.

### 4. Fix loop

| Symptom | Likely cause | Fix in |
|---|---|---|
| `file()`/`fileset()`/`fileexists()` give `null` or empty | Upstream bypassed a carried fork patch | Fork (ask first) |
| Compile error in `gotfparse/pkg/converter` | Upstream API change (e.g. a new `MarkedValue()`) | tfparse |
| `go: requires go >= X` | Upstream raised its `go` directive | `.tool-versions` (CI reads it) |
| `output-diff` shows changed values or keys | Upstream behavior change | Ask: accept and note it, or fix |
| Only `test-left` fails | Change visible to c7n-left | Note as breaking; ask the user |

- **Fork fix:** edit and commit in the fork worktree, then `just
  trivy-test-merge TAG`. Add a fork test if the bug is visible in the fork.
- **tfparse fix:** add a test in `tests/test_tfparse.py` with a fixture under
  `tests/terraform/`.
- After either fix: `just install`, `just test`, `just output-snapshot after`,
  `just output-diff`, `just test-left`. Repeat until clean or until the user
  accepts the remaining diff.

### 5. Publish the fork

Ask the user first, then:

```bash
just trivy-push-merge TAG        # prints the SHA to pin
gh pr create -R cloud-custodian/trivy --head <branch> --base main \
  --title "chore: merge upstream TAG" --body "<conflict notes, patch checks, fixes>"
just use-pinned-trivy <SHA>
just test
```

To check the build uses the pin, run `go version -m tfparse*.so | grep -A1 'aquasecurity/trivy\s'`.

### 6. Notes and version

Write a short **"Relevant to tfparse / c7n-left"** list from these sources:
- the `trivy-upstream-changes` output
- `gh release view TAG -R aquasecurity/trivy`
- the accepted `output-diff`

Include output shape changes, changed function behavior, Go version changes
and HCL/cty bumps. Skip changes outside the terraform parser.

Run `just bump-version` (patch). Use `minor` only if the user agrees that
the output changes are breaking.

### 7. tfparse PR

Show the user the notes and the `output-diff` summary, and ask before you
commit and open the PR. Push to the maintainer's fork remote with an explicit
refspec, then open the PR against `cloud-custodian/tfparse`:

```bash
git push <fork-remote> HEAD:refs/heads/releng/next-release
gh pr create -R cloud-custodian/tfparse --base main \
  --head <fork-owner>:releng/next-release --title "releng: release X.Y.Z"
```
 Use title `releng: release X.Y.Z` and Simplified
Technical English. Body shape:

```
* bump trivy fork pin to <pseudo-version>
  (based on <fork PR URL> and upstream trivy TAG)

* <one bullet per tfparse code/test fix>

* update go and dev dependencies

Relevant upstream changes:
* <list from step 6, or "none found">

- [ ] re-pin to fork main after <fork PR> merges (just use-pinned-trivy main)
```

Leave out the checkbox when there was no fork PR. After the fork PR merges, run
`just use-pinned-trivy main` and `just test`, then push. The fork may squash or
merge, so the branch SHA may not be on `main`. When done, remove the fork
worktree with `git -C ../trivy worktree remove <path>`.

## Common mistakes

- Taking the snapshot `before` after the pin changes: then the diff shows nothing.
- Reading an empty `output-diff` as "safe" when the build did not change.
  Check the trivy `=>` line from `go version -m`.
- Pinning to an upstream-only tag: `use-pinned-trivy` resolves refs on the fork only.
