"""Build all public bridge lists from one GitHub tree. Never check out the source."""
import argparse
import base64
import collections
import hashlib
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

SOURCE = "https://api.github.com/repos/scriptzteam/Tor-Bridges-Collector"
FILES = ("bridges-obfs4", "bridges-obfs4-ipv6", "bridges-webtunnel", "bridges-vanilla")
LIMIT = 4 * 1024 * 1024
HEX = re.compile(r"[0-9a-f]{40}")
FINGERPRINT = re.compile(r"[0-9a-fA-F]{40}")


class FeedError(ValueError):
    """Failure with an aggregate-safe message."""


def require(condition, reason):
    if not condition:
        raise FeedError(reason)


def public(addr):
    return addr.is_global and not (addr.is_multicast or addr.is_reserved or
                                   addr.is_unspecified or addr.is_loopback or
                                   addr.is_link_local or getattr(addr, "ipv4_mapped", None))


def valid_host(host):
    try:
        return public(ipaddress.ip_address(host))
    except ValueError:
        pass
    labels = host.rstrip(".").lower().split(".")
    return (len(host) <= 253 and len(labels) >= 2 and
            labels[-1] not in {"local", "localhost", "internal", "onion", "home", "lan"} and
            re.fullmatch("[a-z]{2,63}", labels[-1]) and
            all(re.fullmatch("[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", x) for x in labels))


def check_record(name, line):
    """Return only aggregate-safe reasons. No address, URL or fingerprint in errors."""
    arg = line.split(" ")
    web = name == "bridges-webtunnel"
    vanilla = name == "bridges-vanilla"
    if not vanilla:
        require(arg.pop(0) == ("webtunnel" if web else "obfs4"), "unexpected transport")
    if len(arg) < 2 or not FINGERPRINT.fullmatch(arg[1]):
        return "fields"
    endpoint = re.fullmatch(r"(\[[a-fA-F0-9:]+\]|[0-9.]+):([0-9]{1,5})", arg[0])
    if not endpoint or not 1 <= int(endpoint[2]) <= 65535:
        return "endpoint"
    try:
        addr = ipaddress.ip_address(endpoint[1].strip("[]"))
    except ValueError:
        return "endpoint"
    if web:
        # WebTunnel uses a documentation address as a placeholder. The URL
        # determines the connection. Do not accept this range for actual relays.
        if not public(addr) and addr not in ipaddress.ip_network("2001:db8::/32"):
            return "non-public"
    elif not public(addr):
        return "non-public"
    elif addr.version != (6 if name == "bridges-obfs4-ipv6" else 4):
        return "family"
    if vanilla:
        return None if len(arg) == 2 else "fields"
    if not web:
        # obfs4proxy expects a 20-byte identity followed by a 32-byte key.
        if (len(arg) != 4 or
                not re.fullmatch(r"cert=[a-zA-Z0-9+/]{70}", arg[2]) or
                not arg[2].endswith(("A", "Q", "g", "w"))):
            return "certificate"
        if not re.fullmatch("iat-mode=[012]", arg[3]):
            return "iat-mode"
        return None

    if len(arg) not in (4, 5) or not re.fullmatch(r"ver=\d{1,3}\.\d{1,3}\.\d{1,3}", arg[-1]):
        return "version"
    if len(arg) == 5:
        option, _, value = arg[2].partition("=")
        if option == "servername":
            if not valid_host(value):
                return "servername"
        elif option == "sni-imitation":
            if not all(valid_host(host) for host in value.split(",")):
                return "sni-imitation"
        else:
            return "option"
    if not re.fullmatch(r"url=https://[a-zA-Z0-9.:-]+(?:/[a-zA-Z0-9/._~%+-]*)?", arg[-2]):
        return "url"
    try:
        u = urllib.parse.urlsplit(arg[-2][4:])
        if not valid_host(u.hostname or "") or u.port == 0 or u.netloc.endswith(":"):
            return "url"
    except ValueError:
        return "url"
    return None


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sanitize(name, data, old):
    require(name in FILES and 0 < len(data) <= LIMIT, "bad list size or type")
    require(re.fullmatch(rb"[ -~\n]+", data), "non-ASCII, control or continuation")
    accepted = {}
    rejected = collections.Counter()
    for line in data.decode("ascii").splitlines():
        require(0 < len(line) <= 2048 and not any(ch in line for ch in '\\#;\x60"$<>|&\''),
                "unsafe record")
        if name == "bridges-vanilla":
            require(line[0].isdigit(), "unexpected directive")
        reason = check_record(name, line)
        if reason:
            rejected[reason] += 1
        elif line in accepted:
            rejected["duplicate"] += 1
        else:
            accepted[line] = None
    require(accepted and sum(rejected.values()) <= max(1, int(len(accepted) * 0.03)),
            "excessive rejection rate")
    if old:
        previous = set(old.decode("ascii").splitlines())
        require(len(previous - accepted.keys()) <= max(1, int(len(previous) * 0.05)),
                "more than five percent lost, review required")
        require(len(accepted) <= len(previous) * 2, "unexpected growth")
        if previous == accepted.keys() and len(previous) == len(old.splitlines()):
            # Reordering alone does not justify a new generation.
            accepted = dict.fromkeys(old.decode("ascii").splitlines())
    output = ("\n".join(accepted) + "\n").encode("ascii")
    return output, {"sha256": digest(output), "source_sha256": digest(data),
                    "count": len(accepted), "rejected": dict(rejected)}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("unexpected redirect")


def api(suffix):
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "collector-feed-check"}
    token = os.getenv("GH_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(SOURCE + suffix, headers=headers)
    for attempt in range(3):
        try:
            with urllib.request.build_opener(NoRedirect).open(request, timeout=20) as response:
                raw = response.read(2 * LIMIT + 1)
            require(len(raw) <= 2 * LIMIT, "response too large")
            return json.loads(raw)
        except (urllib.error.URLError, TimeoutError):
            if attempt == 2:
                raise
            time.sleep(2 ** attempt)


def source(expected, previous):
    head = api("/commits/main")
    sha = head["sha"]
    require(HEX.fullmatch(sha) and (not expected or expected == sha), "source changed")
    require(head["commit"]["verification"]["verified"], "unverified upstream commit")
    if previous and sha != previous:
        require(HEX.fullmatch(previous), "invalid previous revision")
        comparison = api(f"/compare/{previous}...{sha}?per_page=1")
        require(comparison["status"] == "ahead", "source history rewound")
    tree = head["commit"]["tree"]["sha"]
    require(HEX.fullmatch(tree), "invalid tree")
    listing = api("/git/trees/" + tree)
    require(not listing["truncated"] and tree == listing["sha"], "incomplete tree")
    records = {}
    for item in listing["tree"]:
        name = item["path"]
        if name not in FILES:
            continue
        require(item["mode"] == "100644" and item["type"] == "blob" and
                name not in records and 0 < item["size"] <= LIMIT and HEX.fullmatch(item["sha"]),
                "unsafe upstream list")
        obj = api("/git/blobs/" + item["sha"])
        require(item["sha"] == obj["sha"] and obj["encoding"] == "base64", "blob mismatch")
        data = base64.b64decode(obj["content"].replace("\n", ""), validate=True)
        require(len(data) == item["size"] == obj["size"], "partial blob")
        git_hash = hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False)
        require(git_hash.hexdigest() == item["sha"], "bad git blob")
        records[name] = data
    require(set(records) == set(FILES), "incomplete generation")
    return sha, records


def build(expected, apply):
    for name in (*FILES, "feed.json"):
        path = Path(name)
        require(path.is_file() and not path.is_symlink() and
                not path.stat().st_mode & 0o111, "unsafe destination")
    manifest = json.loads(Path("feed.json").read_bytes())
    require(manifest["schema"] == 1, "unexpected feed schema")
    sha, raw = source(expected, manifest["upstream_sha"])
    result = {}
    files = {}
    counts = {}
    for name in FILES:
        old = Path(name).read_bytes()
        require(digest(old) == manifest["files"][name]["sha256"], "local hash mismatch")
        result[name], files[name] = sanitize(name, raw[name], old)
        counts[name] = files[name]["count"]
    changes = any(result[n] != Path(n).read_bytes() for n in FILES)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    report = {"checked_at": now, "checked_sha": sha, "changed": changes, "counts": counts}
    print(json.dumps(report, sort_keys=True))
    if os.getenv("GITHUB_OUTPUT"):
        with open(os.environ["GITHUB_OUTPUT"], "a") as out:
            print("sha=" + sha, "changed=" + str(changes).lower(), sep="\n", file=out)
    if os.getenv("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a") as out:
            print("    " + json.dumps(report, sort_keys=True), file=out)
    if apply and changes:
        for name in FILES:
            Path(name).write_bytes(result[name])
        payload = {"schema": 1, "upstream_sha": sha, "changed_at": now, "files": files}
        Path("feed.json").write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--expected")
    parser.add_argument("--apply", action="store_true")
    args = parser.parse_args()
    try:
        build(args.expected, args.apply)
    except Exception as exc:
        reason = str(exc) if isinstance(exc, FeedError) else type(exc).__name__
        print(f"Feed rejected ({reason}). No promotion.", file=sys.stderr)
        sys.exit(1)
