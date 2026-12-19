"""One operator-initiated read of a Scaleway Managed Database Instance."""

import argparse
import getpass
import http.client
import json
import ssl
import sys
import warnings
from contextlib import closing
from uuid import UUID

REGIONS = ("fr-par", "nl-ams", "pl-waw")
STATUSES = (
    "unknown", "ready", "provisioning", "configuring", "deleting", "error",
    "autohealing", "locked", "initializing", "disk_full", "backuping",
    "snapshotting", "restarting",
)
MAX_BODY = 256 * 1024


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("ambiguous response")
    return result


def read_status(args, secret):
    path = f"/rdb/v1/regions/{args.region}/instances/{args.instance}"
    # A direct connection makes a single request and never follows redirects.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_default_certs()
    connection = http.client.HTTPSConnection("api.scaleway.com", timeout=10, context=context)
    with closing(connection) as client:
        headers = {"X-Auth-Token": secret, "Accept": "application/json"}
        client.request("GET", path, headers=headers)
        response = client.getresponse()
        if response.status != 200 or response.headers.get_content_type() != "application/json":
            raise ValueError("unexpected response")
        body = response.read(MAX_BODY + 1)
        if len(body) > MAX_BODY or response.length:
            raise ValueError("oversized or truncated response")

    data = json.loads(body.decode("utf-8"), object_pairs_hook=unique_object)
    if (
        not isinstance(data, dict)
        or data.get("id") != str(args.instance)
        or data.get("project_id") != str(args.project)
        or data.get("region") != args.region
        or data.get("status") not in STATUSES
    ):
        raise ValueError("unexpected target or status")
    return data["status"]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--region", choices=REGIONS, required=True)
    parser.add_argument("--project", type=UUID, required=True)
    parser.add_argument("--instance", type=UUID, required=True)
    args = parser.parse_args(argv)
    try:
        if not sys.stdin.isatty():
            raise ValueError("interactive terminal required")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            key = getpass.getpass("Dedicated Scaleway application secret key (hidden): ")
        if not key.isascii() or not key.isprintable() or not key.strip():
            raise ValueError("invalid input")
        status = read_status(args, key)
    except (getpass.GetPassWarning, EOFError, KeyboardInterrupt, OSError, ValueError,
            RecursionError, http.client.HTTPException):
        # Response bodies, HTTP errors and even exception text may contain secrets.
        print("Read failed. Check the terminal, target and application policy.", file=sys.stderr)
        return 1
    print(status)
    return 0


if __name__ == "__main__":
    sys.exit(main())
