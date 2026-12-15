#!/usr/bin/env python3
"""Bazel credential helper for the GCS remote cache in GitHub Actions.

Bazel caches the returned header until it expires, so a build makes one
token exchange every few minutes instead of one per cache request.
"""

import datetime
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

SCOPE = "https://www.googleapis.com/auth/devstorage.read_write"


def fetch_json(request):
    for attempt in range(3):
        try:
            with urllib.request.urlopen(request, timeout=10) as response:
                return json.load(response)
        except urllib.error.HTTPError as err:
            if err.code < 500 or attempt == 2:
                raise
        except urllib.error.URLError:
            if attempt == 2:
                raise
        time.sleep(2**attempt)


def main():
    if sys.argv[1:] != ["get"]:
        sys.exit("usage: gcs_credential_helper.py get")
    sys.stdin.read()

    with open(os.environ["GOOGLE_APPLICATION_CREDENTIALS"]) as f:
        config = json.load(f)
    if "service_account_impersonation_url" in config:
        sys.exit("service account impersonation is not supported")

    source = config["credential_source"]
    oidc = fetch_json(
        urllib.request.Request(source["url"], headers=source.get("headers", {}))
    )
    body = urllib.parse.urlencode(
        {
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "audience": config["audience"],
            "scope": SCOPE,
            "requested_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "subject_token": oidc[source["format"]["subject_token_field_name"]],
            "subject_token_type": config["subject_token_type"],
        }
    ).encode()
    token = fetch_json(urllib.request.Request(config["token_url"], data=body))

    # A token exchanged from a GitHub OIDC token lives about 300 seconds.
    expires = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
        seconds=int(token["expires_in"]) * 0.8
    )
    json.dump(
        {
            "headers": {"Authorization": ["Bearer " + token["access_token"]]},
            "expires": expires.strftime("%Y-%m-%dT%H:%M:%SZ"),
        },
        sys.stdout,
    )


if __name__ == "__main__":
    main()
