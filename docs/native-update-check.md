# Native upstream update check (development)

This feature branch adds a read-only command using the official server update feed:

```sh
opencloud update check
opencloud update check --channel rolling
opencloud update check --channel stable --json
```

By default the channel comes from the binary edition. Development builds require explicit selection of rolling or stable. Only those two channels are implemented in this initial version. An explicit selection only changes the query, never the installed edition. SemVer build metadata does not change precedence. The critical flag describes the installed version using the feed's explicit critical list or range; a major upgrade is reported separately. An older upstream version is not an available update.

The feed is fetched via HTTPS with a timeout, response size limit, HTTP status validation and no redirects. Its release URL must match the expected upstream release tag. The feed is informational, not signed installation authorization. No binaries are downloaded, no files are replaced, no server processes are restarted. Fork releases must eventually use a separate trusted distribution mechanism so that upstream binaries cannot silently replace the fork.

Local unit tests: `go test ./pkg/updatecheck`. The fixture records the feed observed on 2026-12-11. No GitHub Actions are added; use the local testbench. This feature is not an installer and must not be used to replace a production installation.
