# Tor-Bridges-Collector

Collecting Tor Bridges.

Why?
```
This is to show how broken Tor bridges distributions are.
Please fix your system!
P.S.: We are against oppressive regimes!
```

Backups:
```
https://tor-bridges-collector.0xc0d3.cc/
https://git.0xc0d3.cc/Tor-Bridges-Collector/
```

Types of pluggable transport:
```
WebTunnel bridges are a censor resistant proxies that try to imitate HTTPS traffic, based on HTTPT research.

Obfs4 bridges makes Tor traffic look random, and also prevents censors from finding bridges by Internet scanning.

Snowflake bridges are improvement upon Flashproxy. It sends your traffic through WebRTC, a peer-to-peer protocol with built-in NAT punching. 

Vanilla bridges are unobfuscated bridges.
```

## NullRoute-Lab validated feed

[![Latest feed check](https://github.com/NullRoute-Lab/Tor-Bridges-Collector/actions/workflows/feed.yml/badge.svg?branch=main)](https://github.com/NullRoute-Lab/Tor-Bridges-Collector/actions/workflows/feed.yml)

This GitHub fork tracks four plaintext files from
[scriptzteam/Tor-Bridges-Collector](https://github.com/scriptzteam/Tor-Bridges-Collector).
The source project supplies no license file. This sync stays within the
existing fork, adds no license grant for upstream material and leaves the
fork's older opaque archives untouched.

Consumers should resolve this repository's `main` once per refresh, then fetch
`feed.json`, `bridges-obfs4`, `bridges-obfs4-ipv6`, `bridges-webtunnel` and
`bridges-vanilla` at that full commit. Verify all four SHA-256 values and
counts together before rendering local templates. Public data can be
unreachable. Never overwrite a user's local additions or publish local scores.

[The weekly workflow](https://github.com/NullRoute-Lab/Tor-Bridges-Collector/actions/workflows/feed.yml)
runs on Sundays at 21:27 UTC and supports manual dispatch on `main`.
It checks a verified commit on the
source default branch, requires forward history, and reads bounded Git blobs
directly from one tree. Only the four regular, non-executable paths are
eligible. Upstream code, archives and workflows are never checked out by
this job. A separate job rechecks the same revision and pushes one
fast-forward commit after validation. It needs no follow-up push event.

The workflow summary records the check time, checked revision, counts and
change flag, including unchanged checks. The badge links to the latest runs.
For a freshness check without the GitHub API, resolve both branches with
one Git request. Fetch the status file at the full `feed-status` commit.

```sh
git ls-remote https://github.com/NullRoute-Lab/Tor-Bridges-Collector.git refs/heads/main refs/heads/feed-status
```

The independent [status file](https://github.com/NullRoute-Lab/Tor-Bridges-Collector/blob/feed-status/status.json)
records `checked_at` in UTC, `revision` matching the verified `main` commit
and `feed_sha256` for the exact bytes of its `feed.json`. Require all three.
Allow for the weekly schedule and runner delays. If the revisions disagree,
keep the previous verified dataset and retry later. The workflow appends
only to `feed-status` when a check succeeds with no changes.

For diagnostics, the Actions API can also report the latest successful run.
Its trigger revision may precede a data promotion.

```sh
gh api 'repos/NullRoute-Lab/Tor-Bridges-Collector/actions/workflows/feed.yml/runs?branch=main&status=success&per_page=1' \
  --jq '.workflow_runs[0] | {checked_at: .updated_at, revision: .head_sha, run: .html_url}'
```

The manifest records the last **content change**, the corresponding
upstream commit, original and accepted hashes, counts and aggregate
rejections. A reorder or source-only change leaves the published revision
intact. Git history retains previous complete generations. On failure, keep
using the last verified revision and inspect the failed run. For a bad
promotion, revert its data commit through a reviewed PR and suspend the
workflow until the underlying issue is resolved.

The parser rejects directive injection, filters non-public network addresses
and requires HTTPS WebTunnel targets. WebTunnel may use an IPv6 documentation
placeholder. Isolated invalid records and duplicates are omitted. More than
3% rejected records or over 5% removed records per file (minimum tolerance
one record), and more than twofold growth, require manual review. Compare
the source revision and aggregate changes before approving exceptional
updates. A new upstream workflow or parser needs a separate code review.

Run `python3 -B -m unittest discover -s ci` for offline fixtures and
`python3 -B ci/feed.py` for a read-only comparison. If GitHub disables
scheduled workflows on an inactive fork, re-enable the workflow and use
manual dispatch to check it.
