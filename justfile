#!/usr/bin/env just --justfile

# Sibling checkouts used by the release recipes. Override with env vars.
trivy_dir := absolute_path(env("TRIVY_DIR", justfile_directory() / "../trivy"))
trivy_worktrees := absolute_path(env("TRIVY_WORKTREES", justfile_directory() / "../trivy-worktrees"))
# Fork merge worktrees: this prefix plus the upstream version without its "v".
trivy_merge_prefix := trivy_worktrees / "merge-upstream-"
trivy_branch_prefix := env("TRIVY_BRANCH_PREFIX", "chore")
c7n_dir := env("C7N_DIR", justfile_directory() / "../cloud-custodian")

# Name .venv explicitly, so that an active virtualenv elsewhere is not used.
uv_run := "uv run --no-project --python .venv"
# uv always rebuilds a path given on the command line, so go changes are built.
uv_install := "uv pip install --python .venv -r requirements-dev.txt -e ."

# Bash snippet: `{{ show_vars }} a b` prints the values of $a and $b. It uses
# stderr, so that output such as $(just trivy-eligible-tag) stays clean.
show_vars := 'show_vars() { local v; for v in "$@"; do printf "%s: %s\n" "$v" "${!v}" >&2; done; }; show_vars'

# List available commands
default:
    @just --list

# Create .venv if it is missing or its Python no longer works
[private]
ensure-venv:
    #!/usr/bin/env bash
    set -euo pipefail
    # A system Python upgrade (e.g. 3.14 -> 3.15) leaves .venv/bin/python
    # working, but its packages stay in the old lib/pythonX.Y directory.
    if .venv/bin/python -c 'import os, site, sys; sys.exit(not os.path.isdir(site.getsitepackages()[0]))' 2>/dev/null; then
        echo "Using existing virtualenv..."
    else
        echo "Creating new virtualenv..."
        uv venv --clear .venv
    fi

# Create virtualenv if it doesn't exist or is missing dependencies
venv: ensure-venv
    @{{ uv_run }} python -c 'import pytest' 2>/dev/null || {{ uv_install }}

# Install development dependencies and rebuild tfparse
install: ensure-venv
    {{ uv_install }}

# Run black code formatter
fmt: venv
    {{ uv_run }} black tfparse tests

# Check code formatting with black
fmt-check: venv
    {{ uv_run }} black --check tfparse tests

# Run flake8 linter
lint: venv
    {{ uv_run }} flake8 --verbose tfparse tests

# Run all linting checks
check: fmt-check lint

# Run tests with pytest
test *args: venv
    {{ uv_run }} pytest {{args}}

# Run tests with coverage
test-cov: venv
    {{ uv_run }} pytest --cov=tfparse tests

# Run all checks (format, lint, test)
all: check test

# Clean up Python cache files and virtualenv
clean:
    find . -type d -name "__pycache__" -exec rm -r {} +
    find . -type f -name "*.pyc" -delete
    find . -type f -name "*.pyo" -delete
    find . -type f -name "*.pyd" -delete
    find . -type f -name ".coverage" -delete
    find . -type d -name "*.egg-info" -exec rm -r {} +
    find . -type d -name "*.egg" -exec rm -r {} +
    find . -type d -name ".pytest_cache" -exec rm -r {} +
    find . -type d -name ".coverage" -exec rm -r {} +
    find . -type d -name "htmlcov" -exec rm -r {} +
    rm -rf .venv

# Install Delve if not present
install-dlv:
    go install github.com/go-delve/delve/cmd/dlv@latest

# Debug Go code with Delve
debug cmd args: install-dlv
    cd gotfparse && dlv debug --check-go-version=false ./cmd/{{cmd}}/main.go -- ../{{args}}

# Update Go dependencies
update-go-dependencies:
    #!/usr/bin/env bash

    # Define the cooldown period in seconds (5 days)
    COOLDOWN_SEC=$((5 * 24 * 60 * 60))
    CURRENT_TIME=$(date +%s)

    # Get all direct dependencies that have an update available
    # We output in JSON format to get the Time field of the latest version
    pushd gotfparse
    echo "$PWD"
    echo "Checking for updates to direct dependencies..."
    go list -m -u -json all | jq -c 'select(.Update != null and .Indirect == false)' | while read -r mod; do
        echo "Processing module: $mod"
        MOD_PATH=$(echo "$mod" | jq -r '.Path')
        NEXT_VER=$(echo "$mod" | jq -r '.Update.Version')
        NEXT_TIME_STR=$(echo "$mod" | jq -r '.Update.Time')

        # Convert ISO8601 time to unix timestamp
        # Note: MacOS 'date' syntax may differ slightly from Linux/GNU
        NEXT_TIME=$(date -d "$NEXT_TIME_STR" +%s 2>/dev/null || date -j -f "%Y-%m-%dT%H:%M:%SZ" "$NEXT_TIME_STR" +%s)

        AGE=$((CURRENT_TIME - NEXT_TIME))

        if [ "$AGE" -ge "$COOLDOWN_SEC" ]; then
            echo "Updating $MOD_PATH to $NEXT_VER (Age: $((AGE/86400)) days)"
            go get -v "$MOD_PATH@$NEXT_VER"
        else
            echo "Skipping $MOD_PATH ($NEXT_VER is only $((AGE/86400)) days old)"
        fi
    done

    echo "Tidying..."
    # Clean up go.mod and go.sum
    go mod tidy -v

    popd
    echo "Done"

# Update dev dependencies (resolved for the oldest supported Python)
update-dev-dependencies:
    uv pip compile --quiet --upgrade --python-version 3.11 requirements-dev.in -o requirements-dev.txt

# Show which trivy source the go module currently resolves to
show-trivy:
    @grep '^replace github.com/aquasecurity/trivy' gotfparse/go.mod

# Point trivy at a local checkout (clone or worktree) and rebuild
use-local-trivy path: venv
    #!/usr/bin/env bash
    set -euo pipefail
    # Use this to validate a fork change end to end before opening a PR.
    # The edit is local-only: a filesystem path must never be committed, so
    # restore it with `just use-pinned-trivy <ref>` when you are done.
    target="$(cd "{{ path }}" && pwd)"
    {{ show_vars }} target
    if [ ! -f "$target/go.mod" ]; then
        echo "error: no go.mod found in $target" >&2
        exit 1
    fi
    (cd gotfparse && go mod edit -replace github.com/aquasecurity/trivy="$target")
    uv pip install --quiet --python .venv -e .
    grep '^replace github.com/aquasecurity/trivy' gotfparse/go.mod

# Pin trivy to a gitref (branch, tag or SHA) on the cloud-custodian fork
use-pinned-trivy ref="main": venv
    #!/usr/bin/env bash
    set -euo pipefail
    # `go list -m` resolves the ref to a pseudo-version, so the base version
    # and commit timestamp are computed by go rather than assembled by hand.
    # The ref must exist on the fork remote -- upstream-only tags will not
    # resolve, since the fork does not carry them.
    fork=github.com/cloud-custodian/trivy
    ref="{{ ref }}"
    {{ show_vars }} fork ref
    cd gotfparse
    version="$(go list -m "$fork@{{ ref }}" | awk '{print $2}')"
    if [ -z "$version" ]; then
        echo "error: could not resolve {{ ref }} on $fork" >&2
        exit 1
    fi
    {{ show_vars }} version
    go mod edit -replace github.com/aquasecurity/trivy="$fork@$version"
    go mod tidy
    cd ..
    uv pip install --quiet --python .venv -e .
    grep '^replace github.com/aquasecurity/trivy' gotfparse/go.mod

# --- Release helpers (see .agents/skills/tfparse-release) ---
# The merge recipes use $TRIVY_TAG when no tag is given. Set it once per release.

# Print the newest upstream trivy release that is at least `days` old
trivy-eligible-tag days="5":
    @echo "days: {{ days }}" >&2
    @gh api 'repos/aquasecurity/trivy/releases?per_page=30' --jq '[.[] | select((.prerelease or .draft) | not) | select((.published_at | fromdateiso8601) <= (now - {{ days }} * 86400))][0].tag_name'

# Print the upstream trivy tag that the fork main is based on
trivy-fork-base:
    #!/usr/bin/env bash
    set -euo pipefail
    trivy_dir="{{ trivy_dir }}"
    {{ show_vars }} trivy_dir
    cd "$trivy_dir"
    git fetch -q origin main
    git fetch -q --tags upstream
    git describe --tags --abbrev=0 origin/main

# List the fork's own patches on top of an upstream base tag
trivy-carried-patches base:
    #!/usr/bin/env bash
    set -euo pipefail
    trivy_dir="{{ trivy_dir }}"
    base="{{ base }}"
    {{ show_vars }} trivy_dir base
    cd "$trivy_dir"
    git fetch -q origin main
    # First-parent skips upstream commits that came in through merges.
    git log --oneline --first-parent --no-merges "{{ base }}..origin/main"

# List upstream changes between two tags in the packages tfparse imports
trivy-upstream-changes from to:
    #!/usr/bin/env bash
    set -euo pipefail
    trivy_dir="{{ trivy_dir }}"
    from="{{ from }}"
    to="{{ to }}"
    {{ show_vars }} trivy_dir from to
    cd "$trivy_dir"
    git fetch -q --tags upstream
    paths=(pkg/iac/scanners/terraform pkg/iac/terraform)
    echo "## Commits touching ${paths[*]} ({{ from }}..{{ to }})"
    git log --oneline --no-merges "{{ from }}..{{ to }}" -- "${paths[@]}"
    echo
    echo "## Diffstat"
    git diff --stat "{{ from }}" "{{ to }}" -- "${paths[@]}"
    echo
    echo "## Go version and HCL/cty dependency changes in go.mod"
    git diff "{{ from }}" "{{ to }}" -- go.mod | grep -E '^[-+](go |toolchain |.*(hashicorp/hcl|zclconf/go-cty|opentofu|hashicorp/terraform))' || echo "(none)"

# Merge an upstream trivy tag into a new fork worktree off origin/main
trivy-merge-upstream tag=env("TRIVY_TAG"):
    #!/usr/bin/env bash
    set -euo pipefail
    # Use a worktree so the main trivy clone and its current branch stay as they are.
    trivy_dir="{{ trivy_dir }}"
    tag="{{ tag }}"
    branch="{{ trivy_branch_prefix }}/merge-upstream-${tag#v}"
    worktree="{{ trivy_merge_prefix + trim_start_match(tag, "v") }}"
    {{ show_vars }} trivy_dir tag branch worktree
    cd "$trivy_dir"
    git fetch -q origin main
    # All upstream tags are needed to find the base.
    git fetch -q --tags upstream
    base="$(git describe --tags --abbrev=0 origin/main)"
    {{ show_vars }} base
    git fetch -q upstream tag "{{ tag }}" --no-tags
    git worktree add -b "$branch" "$worktree" origin/main
    cd "$worktree"
    if ! git merge --no-edit "{{ tag }}"; then
        echo
        echo "Merge conflicts in $worktree:"
        git diff --name-only --diff-filter=U
        echo "Resolve them, commit, then run: just trivy-test-merge {{ tag }}"
        exit 1
    fi
    echo "Merged {{ tag }} into $branch at $worktree"

# Build and test the terraform parts of a fork merge worktree
trivy-test-merge tag=env("TRIVY_TAG"):
    #!/usr/bin/env bash
    set -euo pipefail
    tag="{{ tag }}"
    worktree="{{ trivy_merge_prefix + trim_start_match(tag, "v") }}"
    {{ show_vars }} tag worktree
    cd "$worktree"
    go build ./cmd/... ./pkg/...
    go test ./pkg/iac/scanners/terraform/... ./pkg/iac/terraform/...
    echo "Next: just trivy-use-merge {{ tag }}"

# Point trivy at the fork merge worktree for an upstream tag and rebuild
trivy-use-merge tag=env("TRIVY_TAG"):
    #!/usr/bin/env bash
    set -euo pipefail
    tag="{{ tag }}"
    worktree="{{ trivy_merge_prefix + trim_start_match(tag, "v") }}"
    {{ show_vars }} tag worktree
    "{{ just_executable() }}" --justfile "{{ justfile() }}" use-local-trivy "$worktree"

# Push a fork merge branch (explicit refspec, never the tracked upstream)
trivy-push-merge tag=env("TRIVY_TAG"):
    #!/usr/bin/env bash
    set -euo pipefail
    # The clone may have push.default=upstream, and the branch tracks
    # origin/main. A plain `git push -u origin <branch>` then pushes to main.
    tag="{{ tag }}"
    branch="{{ trivy_branch_prefix }}/merge-upstream-${tag#v}"
    worktree="{{ trivy_merge_prefix + trim_start_match(tag, "v") }}"
    {{ show_vars }} tag branch worktree
    cd "$worktree"
    current="$(git rev-parse --abbrev-ref HEAD)"
    if [ "$current" != "$branch" ]; then
        echo "error: worktree is on $current, expected $branch" >&2
        exit 1
    fi
    git push origin "HEAD:refs/heads/$branch"
    git branch --set-upstream-to="origin/$branch"
    # go cannot resolve branch names that contain a slash, so pin by SHA.
    echo "Pin with: just use-pinned-trivy $(git rev-parse HEAD)"

# Save normalized parser output for the test fixtures to build/snapshots/<name>
output-snapshot name: install
    #!/usr/bin/env bash
    set -euo pipefail
    out="build/snapshots/{{ name }}"
    rm -rf "$out" "$out".{go,python}.txt
    {{ uv_run }} python scripts/output_snapshot.py "$out"
    # Record what this build used. Keep the files outside $out, so that
    # output-diff compares only parser output.
    uv pip freeze --python .venv > "$out.python.txt"
    suffix="$({{ uv_run }} python -c 'import sysconfig; print(sysconfig.get_config_var("EXT_SUFFIX"))')"
    go version -m "tfparse$suffix" > "$out.go.txt"
    # A local trivy replace shows only as "(devel)", so add its commit.
    trivy_path="$(awk '$1 == "=>" && $2 ~ "^/" {print $2}' "$out.go.txt")"
    if [ -n "$trivy_path" ]; then
        commit="$(git -C "$trivy_path" describe --always --dirty --abbrev=40 --exclude '*')"
        echo "local trivy commit: $commit" >> "$out.go.txt"
    fi
    echo "Build info: $out.go.txt $out.python.txt"

# Diff two output snapshots (default: before vs after). Exits 1 if they differ.
output-diff a="before" b="after":
    diff -ru "build/snapshots/{{ a }}" "build/snapshots/{{ b }}" && echo "No output changes"

# Run the c7n-left test suite against this tfparse checkout
test-left *args:
    #!/usr/bin/env bash
    set -euo pipefail
    # Same steps as the LeftTests CI job. Do not use `uv run --with-editable`:
    # the PyPI tfparse from the c7n-left lock file hides the editable one.
    export VIRTUAL_ENV="{{ justfile_directory() }}/build/c7n-left-venv"
    uv venv --quiet --clear "$VIRTUAL_ENV"
    cd "{{ c7n_dir }}"
    uv sync --quiet --frozen --inexact --active --project tools/c7n_left
    uv pip install --quiet -e "{{ justfile_directory() }}"
    uv run --active --no-sync --project tools/c7n_left pytest tools/c7n_left/tests {{ args }}

# Bump the package version in setup.py (part: major, minor or patch)
bump-version part="patch":
    #!/usr/bin/env -S uv run --no-project --script
    import re
    from pathlib import Path
    p = Path("setup.py")
    src = p.read_text()
    m = re.search(r'version="(\d+)\.(\d+)\.(\d+)"', src)
    major, minor, patch = map(int, m.groups())
    part = "{{ part }}"
    if part == "major":
        major, minor, patch = major + 1, 0, 0
    elif part == "minor":
        minor, patch = minor + 1, 0
    elif part == "patch":
        patch += 1
    else:
        raise SystemExit(f"unknown part: {part}")
    new = f"{major}.{minor}.{patch}"
    p.write_text(src[: m.start()] + f'version="{new}"' + src[m.end() :])
    print(f"{'.'.join(m.groups())} -> {new}")

# Update go and dev dependencies, rebuild, and run tests (set the trivy pin first)
release-prep: update-go-dependencies update-dev-dependencies install test
