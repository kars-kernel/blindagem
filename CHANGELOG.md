# Changelog

All notable changes to this project are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/1.1.0/) and the project
uses [semantic versioning](https://semver.org/).

## [Unreleased]

### Fixed

- **SSH fixes had no effect when another drop-in came first.** The playbook wrote
  `10-blindagem.conf` and reported success, but sshd keeps the first value it reads. The SSH
  fixes are now one task that writes `00-blindagem.conf`, checks `sshd -T`, restarts sshd, and
  puts that file back if one of those steps fails.
- **The playbook could lock everybody out.** With a key only for root, it disabled passwords and
  root login. It now has to run over SSH, with a key, as a regular user who has sudo, and logs in
  once more to prove it before changing anything. `blindagem_authorized_keys` has no effect.
- `ssh.password_auth` passed while PAM still asked for a password through keyboard-interactive,
  `ssh.root_login` did not see `Match User root`, and `ssh.config_perms` ignored
  `sshd_config.d`. A host that passed with 1.0.0 may now fail.
- `-e skip_service_restart=false` skipped the restarts, because Ansible passes `false` as text.
- The firewall fix only opened the port Ansible connects to. It now opens every port sshd
  listens on.
- **`blindagem.pyz` could not find its own files.** `fix` wrote a playbook with 0 tasks and
  listed every finding as manual work, `audit --html` crashed, and `explain` said that no
  check had an automated fix. The `blindagem-1.0.0.pyz` of the 1.0.0 release has this problem;
  the pip install does not.
- `fix` and `explain` now stop with exit code 2 when the remediation files are missing, instead
  of reporting that nothing can be automated.
- `blindagem.pyz` crashed on start when built with `typer` 0.29 or later.

### Added

- `fix --skip`. `--only`, `--skip` and `--category` also work with `--from-json`, and an unknown
  check id is an error.

### Changed

- SSH fixes are chosen when generating the playbook, no longer with `--tags <check id>`, which is
  now refused. The category tag `ssh` still works.
- The `10-blindagem.conf` written by 1.0.0 is left as it is. The new file is read first.

## [1.0.0] — 2026-09-16

First complete release: audit, report, remediate.

### Added

- **Audit engine.** A `Host` layer with a configurable root, a plugin registry, and a runner
  that converts an exception inside a check into an `error` result instead of aborting the
  audit. `needs_root` checks return `error` with a clear message when run unprivileged.
- **29 checks** in eight categories: SSH, accounts, permissions, network, kernel, updates,
  services and mount options. Each one carries its own rationale and remediation text, with
  the CIS recommendation number as a reference only.
- **Scoring** weighted by severity, where `skip` and `error` are excluded and reported as
  coverage instead of counting as passes, and any failing `critical` check caps the score at 49.
- **Reports**: a JSON document (`schema_version` 1.0, documented in `docs/report-format.md`)
  and a self-contained HTML report with no external requests.
- **`--compare old.json`** showing what was fixed, what regressed and how the score moved.
- **`--fail-under N`** exiting non-zero, so the tool works as a pipeline gate.
- **Profiles and accepted exceptions** in `blindagem.yaml`. An accepted finding keeps its real
  status in the report along with its justification, and scores as a pass.
- **`blindagem fix`** generating an Ansible playbook from the failures only, each task tagged
  with its check id and its category, with guards that refuse to lock the administrator out
  and `sshd -t` validation on every SSH change.
- **Offline auditing** with `--root /mnt/image`, and a single-file `blindagem.pyz` build.
- **Tests**: 148 unit tests against a fake rootfs, integration tests against deliberately weak
  and hardened containers, and an end-to-end job that applies the generated playbook and
  asserts the score improved.

### Security

- The audit is read-only; a test asserts the audited tree is unchanged byte for byte.
- Reports name accounts and files, never password hashes, keys or file contents; a test
  asserts no hash reaches either output format.
