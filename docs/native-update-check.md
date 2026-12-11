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

## Local fork signature verification

The local channel uses a separate trust root: an Ed25519 public key provisioned by the administrator, not supplied by the release feed. A detached raw 64-byte Ed25519 signature covers the exact JSON manifest bytes. Schema 1 fields are schema, channel (local), version (canonical SemVer), sequence (positive monotonically assigned release number), source_commit (40 lowercase hex digits), os, arch, size and sha256 (64 lowercase hex digits). Linux amd64 and arm64 are supported.

```sh
opencloud update verify --public-key release-public.pem --manifest manifest.json --signature manifest.sig --binary opencloud
```

This offline command verifies authenticity and binary integrity at the time of reading. It does not execute, install, or authorize a version transition. Sequence persistence, replay/downgrade prevention, key rotation, publisher tooling and local feed transport are not implemented yet. A future installer must reverify the actual bytes it installs and use a protected staging directory; a previous verification result is not sufficient. The private key must never be copied to the server or committed to Git.

## Read-only update policy assessment

Pass `--installed-sequence N` to `opencloud update verify` to assess a verified candidate against the running binary and an explicitly supplied trusted, positive installed release sequence. A replay or lower sequence, semantic version downgrade, identical version, prerelease, or major/minor transition fails with a nonzero exit status. Distinct builds of the same upstream version are ordered by sequence, not by their Git metadata. Patch releases are eligible for this preliminary policy only; this does not establish migration safety. Verification without the flag still only verifies authenticity and integrity.

The supplied sequence is a development/test interface, not a persistent replay defense. Production installation must load protected state, bind it to the installed release, reverify the actual staged binary, lock concurrent updates, and transactionally maintain monotonic state. Initial provisioning and migration procedures are separate and not implemented. No installation is performed.

## Initial installed release state (Linux)

`opencloud update state init --state-dir DIR --public-key KEY --manifest MANIFEST --signature SIG` creates installed.json exactly once. It requires a signed manifest matching the version and actual bytes of the running executable (/proc/self/exe). The existing absolute state directory must be owned by the effective user with mode 0700; the state file is mode 0600, published without overwrite. The state records the manifest and SHA256 of the separately trusted public key file (exact PEM bytes). Directory ancestors, the key location, and the installation must be protected by the administrator. Run production provisioning only with independently approved release and sequence information; never use a disposable test key.

`opencloud update state status --state-dir DIR --public-key KEY` verifies state permissions, key binding, version and executable hash before printing JSON. `opencloud update verify --state-dir DIR ...` evaluates a signed candidate against that state. It is mutually exclusive with the development --installed-sequence flag. Missing or inconsistent state fails closed.

This is initial provisioning and read-only assessment, not an installer. There is deliberately no command to advance, reset or overwrite state. Transactional installation, concurrent update locking, monotonic state advancement and recovery are still required. Restoring an old filesystem snapshot or deleting state and deliberately reprovisioning it is outside this initial protection; it is not a hardware monotonic counter.

## Protected release preparation (Linux)

`opencloud update prepare --state-dir DIR --public-key KEY --manifest MANIFEST --signature SIG --binary BINARY` reads installed state and verifies the executing binary, checks the candidate signature and sequence/version policy, then copies the candidate into a new private staging directory. The copied bytes are hashed and checked before an atomic, no-replace directory rename to staged-N. All three files are mode 0600, the directory is private, and the original binary and installed.json remain unchanged. The filesystem must support Linux RENAME_NOREPLACE and directory sync. Normal errors clean temporary directories; abrupt termination may leave hidden .prepare-* directories. No executable permissions are granted. A future installer must reverify the staging files and state under an exclusive update lock, and handle recovery; preparation is not installation authorization.

Installed state initialization also uses Linux RENAME_NOREPLACE. Unlike publication through a temporary hard link, the state file has a single link immediately after publication, including if the process is interrupted before cleanup. Directory sync remains required for crash durability; an error after publication must be investigated rather than resetting state.

## Experimental managed activation (Linux, offline test installations only)

The first activation implementation deliberately uses a new managed layout, not the existing /usr/local/bin binary layout. The private root contains a relative symlink current -> release-N. Each release directory is mode 0700 and contains opencloud, installed.json and optionally the original signed manifest and signature. The initial generation is explicitly provisioned using state init executed by the binary in that generation. Never use a disposable test key in production.

Prepare a candidate with the current executable and its resolved (non-symlink) state directory. Then invoke current/opencloud update activate --installation-dir ROOT --public-key KEY --sequence N --offline. The sequence identifies staged-N within the current release directory. All services must already be stopped; the flag is an operator acknowledgement, not service detection. An exclusive advisory file lock serializes cooperating activations. The executing binary must be the actual current generation inode. The candidate signature and policy are checked again; the copied binary is hashed before its new state and executable permissions are finalized. A durable new release directory is published without overwrite, then a single atomic symlink replacement changes the active binary and matching installed state together. The old release remains intact.

No process is restarted, no candidate is automatically executed, no configuration/data migration or health check is performed, and no production installation is authorized. If activation fails after publishing a generation but before switching current, it leaves an inactive release directory; do not delete or overwrite it blindly. Inspect current and state. Full recovery, protected sequence high-water mark across rollbacks, cleanup and service integration are still required. Manual pointer rollback is not an implemented recovery procedure. All paths and ancestors must remain trusted and protected from non-cooperating writers.

Activation now also refuses to proceed when a newer retained generation already exists, or when a managed release directory name is invalid. This prevents continuing blindly after an interrupted publication or manual pointer rollback while generation history is retained. It is not a persistent high-water mark independent of that history; removal or restoration of historical files by an administrator can defeat this check. Recovery remains an explicit future operation. The symlink switch syncs both directories involved in the rename.

## Explicit offline activation recovery

If a complete release-N was published but current was not switched, the current managed executable can run `opencloud update resume --installation-dir ROOT --public-key KEY --sequence N --offline`. The current release must still have its staged-N signed manifest and signature. The command locks the installation, verifies current inode and installed state, requires a higher sequence and refuses to skip any higher retained generation. It checks the signature, version policy, exact retained manifest/signature bytes, candidate executable mode and hash, and matching installed state before switching current. It does not recopy or delete either release.

The operator must determine that completing the activation is appropriate: filesystem history alone cannot distinguish interrupted publication from a deliberate rollback. This command never rolls back, restarts services or checks application health. Missing, damaged or conflicting artifacts fail closed and need separate investigation. Recovery tests reproduce the filesystem state of an interrupted publication, not an actual power outage. Production rollback and a durable independent high-water mark remain open.

## Read-only managed installation inspection

Run the current managed executable with `update inspect --installation-dir ROOT --public-key KEY` while no concurrent maintenance is running. It verifies the current executable inode, installed state, key fingerprint, version and binary hash, lists canonical retained release directory sequences in numerical order, and reports the highest retained sequence and recovery_required (true if a higher generation exists). The latter is a diagnostic hint, not proof of interrupted activation or authorization to resume. Retained directory names alone do not authenticate the retained releases. The command produces JSON, creates no lock file, does not execute candidates, and does not change any files. It checks the current pointer again before returning; the result is not a transactional snapshot against concurrent writers.

## Experimental offline rollback

Both active and preceding generations must retain their original signed manifest and signature. For the initially provisioned generation, copy the exact signed manifest and signature into the generation directory from trusted provisioning inputs. Run the current managed binary with `update rollback --installation-dir ROOT --public-key KEY --sequence PREVIOUS --offline --data-compatible`. The two flags are operator acknowledgements, not service detection or a data compatibility check.

Under the installation lock, rollback verifies the current executable and state and authenticates both retained releases. Only the immediately preceding retained sequence is eligible, with no newer inactive generation and no major/minor change. Before the atomic pointer switch it durably writes rollback.json recording both manifests, without overwrite. Both generations and their states are retained. The rollback record blocks subsequent activate/resume/rollback operations in binaries supporting this fence; inspect reports rollback_recorded. This is intentionally a fail-closed maintenance stop, not a fully implemented recovery workflow. No automatic removal of the record, forward recovery after rollback, or data backup/restore is implemented. Older executables that predate the fence will not honor it; use only fence-aware builds for the rollback integration test. The retained history is not an independent monotonic counter, and an administrator restoring or editing the installation can defeat the protection. Never use this experimental command in production.

Inspection authenticates a retained rollback record by comparing both manifests against independently verified retained releases and states. It reports rollback_status as none, pointer-not-switched, or pointer-restored, and maintenance_blocked/recovery_required if a record or newer retained generation exists. This describes the pointer and maintenance fence only, never application health or data compatibility. Invalid records fail inspection rather than being treated as safe. No record is cleared.

## Interrupted offline rollback recovery

If inspect reports pointer-not-switched, explicitly invoke the current managed binary with `update resume-rollback --installation-dir ROOT --public-key KEY --sequence PREVIOUS --offline --data-compatible`. The same exclusive lock, current executable inode and installed-state checks apply as for rollback. Recovery requires the protected existing rollback record (0600, effective owner, one link), independently verified signed releases, the exact recorded target, immediately preceding retained generation and compatible version policy. It completes only the atomic pointer switch. The rollback record and both installed states remain intact; a completed rollback is not repeated. The flags acknowledge offline services and compatible data, not automatic checks. The simulated interruption test does not prove power-loss durability. Forward recovery and removal of the maintenance fence are not implemented.

## Independent high-water record (experimental)

Activation and activation recovery persist `high-water.json` in the protected installation root, after verifying and durably publishing the release and before switching current. Rollback and rollback recovery persist the verified source release before moving backward. The record includes the complete highest verified manifest and key fingerprint, uses a synced 0600 temporary file and atomic rename under the installation lock, and never decreases. A same-sequence substitution is rejected. Normal activation from below the recorded sequence is blocked even if the newer directory is missing. Activation resume can complete the exact recorded generation only; it still requires retained signed staging and the published release. Inspection reports high_water_sequence (zero when absent in a legacy installation). The rollback fence is intentionally retained. This is trusted local metadata, not an external monotonic counter; older updater binaries do not enforce it, and deleting/restoring the whole trusted installation or record is outside this protection. Retain all generations and never deploy mixed-version updater control paths in production. Forward repair and safe maintenance release remain separate work.

## Experimental forward repair after rollback

Prepare a newly signed release in the active rolled-back generation using `update prepare`, then invoke that current binary with `update repair --installation-dir ROOT --public-key KEY --sequence NEW --offline --data-compatible`. The completed rollback record and both original signed releases must remain intact. The candidate must satisfy the version/sequence policy against both original releases, differ in source commit and binary, and be strictly newer than the rejected release. The protected high-water record must match the rejected release or the exact already published repair. Publication reuses the normal verified atomic no-overwrite generation writer; the high-water mark advances before switching current. If publication was interrupted before the switch, the same command with the same signed candidate can complete it; no alternate candidate may replace the published generation. The original rollback record remains unchanged and normal activation/rollback is blocked. Inspection of the corrected active generation reports repair-activated only after verifying its signed manifest, binary, state and high-water record. This does not certify application health. The flags are operator acknowledgements. Maintenance finalization, service health checks, and recovery from a failed repair after pointer switching are not implemented. Unit tests use synthetic signed releases; a three-release integration test needs a repair-aware initial binary. Never use this experimental workflow on production data.

Inspection distinguishes a verified published but not activated forward repair (`repair-published`) from a completed rollback (`pointer-restored`). The pending candidate must follow the retained rollback pair and match the high-water record or be ready to advance it. Recovery requires byte-identical retained manifest and detached signature, not just equal decoded fields. Service health is not inferred.
