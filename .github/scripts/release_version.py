#!/usr/bin/env python3
"""Validate the release version and emit GitHub Actions outputs."""

import re
import sys


def release_version(tag):
    match = re.fullmatch(
        r"v(0|[1-9][0-9]{0,5})\.(0|[1-9][0-9]?)\.(0|[1-9][0-9]?)(?:\.([1-9][0-9]?))?"
        r"(-[0-9A-Za-z]+([.-][0-9A-Za-z]+)*)?",
        tag,
    )
    if not match:
        raise ValueError("Invalid release tag or versionCode components")
    major, minor, patch = map(int, match.group(1, 2, 3))
    # vX.Y.Z.N is the fork's Nth release on upstream X.Y.Z. Two digits per part
    # sort it after X.Y.Z and before X.Y.(Z+1), so each release can update the last.
    revision = int(match.group(4) or 0)
    code = ((major * 100 + minor) * 100 + patch) * 100 + revision
    if not 1 <= code <= 2_100_000_000:
        raise ValueError("Invalid Android versionCode")
    return {
        "tag": tag,
        "version": tag[1:],
        "code": code,
        "prerelease": "true" if match.group(5) else "false",
    }


if __name__ == "__main__":
    try:
        outputs = release_version(sys.argv[1])
    except ValueError as error:
        sys.exit(str(error))
    for key, value in outputs.items():
        print(f"{key}={value}")
