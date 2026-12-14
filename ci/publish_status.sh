#!/usr/bin/env bash
# Run only after a successful check of the exact published data revision.
set -euo pipefail

revision=$(git rev-parse HEAD)
[[ "$revision" =~ ^[0-9a-f]{40}$ ]]
[[ -f feed.json && ! -L feed.json ]]
git diff --quiet HEAD -- feed.json

remote_git() {
    git -c credential.helper='!gh auth git-credential' "$@"
}

# Branch content is never checked out or executed. The parent is used only
# to append a fast-forward commit. Reject a pre-existing unrelated branch.
previous=$(remote_git ls-remote origin refs/heads/feed-status)
parents=()
if [[ -n "$previous" ]]; then
    remote_git fetch --quiet --no-tags --depth=1 origin refs/heads/feed-status
    parent=$(git rev-parse FETCH_HEAD)
    [[ "$previous" == "$parent"$'\t'refs/heads/feed-status ]]
    [[ "$(git ls-tree --name-only "$parent")" == status.json ]]
    parents=(-p "$parent")
fi

digest=$(sha256sum feed.json | cut -d' ' -f1)
timestamp=$(date -u +%Y-%m-%dT%H:%M:%SZ)
blob=$(jq -nc --arg checked_at "$timestamp" --arg revision "$revision" \
    --arg feed_sha256 "$digest" '{checked_at: $checked_at, revision: $revision, feed_sha256: $feed_sha256}' |
    git hash-object -w --stdin)
tree=$(printf '100644 blob %s\tstatus.json\n' "$blob" | git mktree)
commit=$(git -c user.name='github-actions[bot]' \
    -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
    commit-tree "$tree" "${parents[@]}" -m "Record successful check for $revision")

main=$(remote_git ls-remote origin refs/heads/main)
[[ "$main" == "$revision"$'\t'refs/heads/main ]]
remote_git push origin "$commit:refs/heads/feed-status"
