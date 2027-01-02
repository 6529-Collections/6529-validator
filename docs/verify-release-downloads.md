# Check a release file

The [release history](https://6529.io/validator/releases) keeps the size and SHA-256 of each file after the website stops offering it. For example, when version `0.31.21` replaced `0.31.20`, the older `SHA256SUMS` URL returned HTTP 404. Operators who kept a copy can still check it against the signed list.

## Verify the release list

Save the [release list](https://6529.io/validator/releases.json) and [signature](https://6529.io/validator/releases.json.sig) in a directory called `before`. Keep the names `releases.json` and `releases.json.sig` and leave the files unchanged. Use a trusted validator you already have. Never run a binary you are trying to verify.

In these shell examples, set `VALIDATOR` to the absolute path of that trusted executable. Run the commands from the repository root.

```sh
"$VALIDATOR" update check --feed before/releases.json --require-pq --json
```

The validator checks both signatures and rejects a list more than 30 days old. Stop if the check fails. Even a valid list can fall behind a new release.

## Check a local copy

Use the [file checker](../scripts/check_release_download.py) with Python 3. It runs the validator check again and compares the file size and SHA-256 with the record for the exact version and filename.

```sh
python3 -I -B scripts/check_release_download.py --validator "$VALIDATOR" \
  --feed before/releases.json --version 0.31.20 --copy SHA256SUMS
```

Replace `0.31.20` with the version you want to check. For a different file, pass its exact name in the list with `--name` and the local path with `--copy`.

`MATCH` confirms only the bytes you supplied. Checking `SHA256SUMS` alone does not verify an installer or authorize an upgrade. If the size or digest differs, stop and keep the file out of use.

## Investigate a 404

A 404 alone cannot tell you why a download failed. First confirm the URL follows `/validator/download/<version>/<filename>` and matches the list. For a 404 at that exact path, fetch a fresh list and signature into a separate directory called `after`. Keep the original pair.

```sh
python3 -I -B scripts/check_release_download.py --validator "$VALIDATOR" \
  --feed before/releases.json --version 0.31.20 --after-404 after/releases.json
```

The checker verifies both lists. It rejects an older sequence, conflicting lists at the same sequence, a missing or changed file record, or an unsafe requested or newest version.

The [website policy](https://github.com/6529-Collections/6529seize-frontend/blob/main/lib/validator-page/releaseDownload.ts) offers the newest release and allows `0.1.0-rc.15` by its own versioned URL. The site excludes unsafe versions and offers no downloads if the newest version is unsafe. Keep the checker's exception list in sync with that policy.

- **Offered version.** A missing file fails the check. Investigate the download path and publication.
- **Historical version.** If the policy excludes the version, the checker reports `HISTORICAL`. This includes a release that became historical during your check. No file has passed verification.

Both `MATCH` and `HISTORICAL` exit with status zero. Use only `--copy` when you need proof about a file. Any error returns a nonzero status. The checker never downloads or installs a release.
