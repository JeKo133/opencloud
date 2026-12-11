# Native upstream update check (development)

This feature branch adds a read-only command using the official server update feed:

```sh
opencloud update check
opencloud update check --channel rolling
opencloud update check --channel stable --json
```

By default the channel comes from the binary edition. Development builds require explicit selection of rolling or stable. Only those two channels are implemented in this initial version. An explicit selection only changes the query, never the installed edition. SemVer build metadata does not change precedence. The critical flag describes the installed version using the feed's explicit critical list or range; a major upgrade is reported separately. An older upstream version is not an available update.

The feed is fetched via HTTPS with a timeout, response size limit, HTTP status validation and no redirects. Its release URL must match the expected upstream release tag. The feed is informational, not signed installation authorization. The check command downloads no binaries, replaces no files and restarts no server processes. Fork releases must eventually use a separate trusted distribution mechanism so that upstream binaries cannot silently replace the fork.

Local unit tests: `go test ./pkg/updatecheck`. The fixture records the feed observed on 2026-12-11. No GitHub Actions are added; use the local testbench. This feature is not an installer and must not be used to replace a production installation.

## Explicit upstream staging

```sh
opencloud update download --upstream --channel rolling --version 9.3.0 --output-dir /artifacts
```

The version must match the currently advertised release and cannot be older than the running binary. Equal versions are intentionally allowed for integration testing. Linux amd64 and arm64 are supported initially. The GitHub release must not be a draft or prerelease. The exact platform asset, uploaded state, expected URL, size and GitHub-provided SHA256 digest are validated. HTTPS redirects are restricted to the known GitHub release hosts. A temporary file is checked before being published via a non-overwriting hard link. No executable permissions are granted and the download is never executed. Use an existing trusted local output directory supporting hard links. Failed transfers remove their temporary files during normal error handling; abrupt process termination may leave an incomplete hidden file. The digest is obtained through HTTPS from GitHub release metadata, not an independently verified publisher signature. This mechanism stages upstream binaries only; automatic installation remains unimplemented.
