# blindagem 🛡️

> Read-only hardening auditor for Linux servers: CIS-inspired checks, a 0–100 score, an HTML report and an Ansible playbook to fix what's wrong.

![CI](https://github.com/kars-kernel/blindagem/actions/workflows/ci.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.11%2B-blue)
![Ansible](https://img.shields.io/badge/remediation-Ansible-EE0000)
![License](https://img.shields.io/badge/license-MIT-green)

<!-- Record a demo and drop it here: asciinema rec + agg, or peek.
     ![demo](docs/screenshots/demo.gif) -->

[Leia em português](README.pt-BR.md)

## Why

Most server compromises start with boring misconfigurations: root login over SSH, a weak
password policy, a forgotten telnet service, a world-readable `/etc/shadow`. blindagem finds
them in seconds, explains what an attacker would do with each one, and generates the fix —
without changing anything on its own.

```
╭──────────── 🛡️  blindagem ────────────╮
│ 72/100  GOOD                          │
│                                       │
│ web-01 · Debian GNU/Linux 12          │
│ profile: server · running as root     │
│ coverage: 27/29 checks evaluated      │
╰───────────────────────────────────────╯
 check                sev       status  result
 accounts.extra_uid0  critical  fail    Accounts other than root have UID 0
                                          toor (UID 0, shell /bin/sh)
 ssh.root_login       high      fail    SSH allows direct root login
 perms.shadow         high      fail    /etc/shadow is too permissive
```

## Quick start

```bash
pipx install git+https://github.com/kars-kernel/blindagem
sudo blindagem audit --html report.html
blindagem fix -o fix.yml && ansible-playbook -i myserver, fix.yml --check --diff
```

Or copy a single file to the server: download `blindagem.pyz` from the latest release and run
`sudo python3 blindagem.pyz audit`. No pip, no virtualenv, nothing installed on the host.

## What it does

- **29 checks** across SSH, accounts, permissions, network, kernel, updates, services and
  mount options — see [docs/checks.md](docs/checks.md).
- **A score with its coverage**, so 95 out of 3 evaluated checks cannot pass for a clean server.
- **`explain <id>`** for every check: what it looks at, why it matters, how to fix it.
- **Self-contained HTML report** — one file, no network, opens anywhere.
- **`fix -o fix.yml`** builds an Ansible playbook from what actually failed, tagged per check
  and per category, with guards that refuse to lock you out.
- **`--root /mnt/image`** audits a mounted image or backup offline.
- **`--fail-under 70`** exits non-zero, so it works as a pipeline gate.
- **`--compare old.json`** shows what improved and what regressed since the last run.

## Before and after

Numbers from `bash tests/e2e/run.sh` against the weak test container, 2026-12-24, with 17 of
29 checks evaluated (the `container` profile skips what cannot apply there):

| Step | Score | Failing checks |
|---|---|---|
| Before | 49 | 10 |
| After the playbook | 49 | 1 |
| After also removing the extra UID 0 account by hand | 100 | 0 |

The score stays at 49 after the playbook because a failing critical check caps it there, and
the playbook never deletes accounts. The numbers move with the updates pending in the base
image, which the playbook only installs when asked to (`--tags updates.pending`).

## Applying the fixes

```bash
blindagem fix -o fix.yml                              # everything that failed
blindagem fix --skip ssh.x11_forwarding -o fix.yml    # or a selection: --only, --skip, --category
ansible-playbook -i myserver, -u alice fix.yml --check --diff
ansible-playbook -i myserver, -u alice fix.yml
```

`alice` has to be a regular user who logs in with an SSH key and has sudo. When the playbook is
about to disable root or password logins, or turn on the firewall, it first logs in once more
with nothing but the key. If that works, you do not need what it is about to close. If you
connect as root, with a password or without SSH, it stops before changing anything. With console
access you can skip this: `-e blindagem_allow_lockout=true`.

The SSH fixes are a single block: it tries the new settings, writes
`/etc/ssh/sshd_config.d/00-blindagem.conf`, checks the result with `sshd -T`, restarts sshd and
logs in again. If any step fails, `/etc/ssh` goes back to what it was. For that reason they cannot
be picked with `--tags ssh.root_login`; choose them when generating the playbook. `--tags ssh`
works.

What it does not cover:

- Options given on the sshd command line (`sshd -o ...`) win over every file, and neither the
  audit nor the playbook sees them.
- `Match` blocks are checked for root and for the account you connect with. The others are
  listed, not judged.
- The login proves that you get in today, from where you are. An account, password or key that
  expires tomorrow, or a key only valid from this address (`from=`), passes too.
- Putting the configuration back after a failed login uses the connection Ansible already has
  open. If you turned `ControlPersist` off, there is none, and the copy stays in the directory
  under `/tmp` that the playbook prints. Closed ports in the firewall are not undone.
- If logins need a second factor through keyboard-interactive, `ssh.password_auth` cannot be
  applied: the playbook says so and changes nothing. Leave it out with `--skip`.
- The restart is tested through the init script, in Debian and Ubuntu containers. Restarting
  through systemd, and sshd started by a systemd socket, are not tested.

## Architecture

```mermaid
flowchart LR
    H[Host layer<br/>files + commands] --> C[checks/ plugins]
    C --> R[runner]
    R --> S[scoring]
    S --> O[table / JSON / HTML]
    R --> F[remediation]
    F --> P[Ansible playbook]
```

Details in [docs/architecture.md](docs/architecture.md).

## Checks

See [docs/checks.md](docs/checks.md), generated by `blindagem list-checks --markdown`.
Checks are *inspired by* the CIS Benchmarks; this tool does not certify compliance.

## Design decisions

- **Read-only audit.** The audit never writes. Remediation is a separate artifact the
  administrator reviews and applies with Ansible. That is what makes it safe to run in
  production during business hours.
- **One Host abstraction.** Every check reads through `host.py`, so tests run against a fake
  rootfs in the repository — the full suite takes under a second, with no container and no
  root — and `--root` audits offline images for free.
- **Honest results.** `skip` and `error` are excluded from the score and reported as
  coverage, instead of silently counting as passes. Any failing `critical` check caps the
  score at 49: one account without a password undoes everything else.
- **Accepted risks stay visible.** An exception in `blindagem.yaml` scores as a pass but is
  printed with its justification. Nothing disappears from the report.
- **Prove access, do not predict it.** Whether an account can log in depends on dozens of
  settings. Instead of reading them, the playbook logs in the way you will have to afterwards.

## Configuration

```yaml
# blindagem.yaml
profile: server            # server | workstation | container
exceptions:
  net.ip_forward: this host runs containers, so it has to forward packets
```

See [blindagem.yaml.example](blindagem.yaml.example).

## Testing

```bash
pytest -m "not docker and not pyz"    # unit tests against the fake rootfs, ~1s
pytest -m pyz             # builds blindagem.pyz and compares it with the package
pytest -m docker          # audits and fixes real containers (needs Docker and Ansible)
bash tests/e2e/run.sh     # audit -> apply the playbook -> audit again, score must rise
```

## Security notes

- The auditor reads; it never changes the audited system.
- Reports name the account or the file, never a password hash, a key or a config file's
  contents.
- The weak container under `tests/docker/` is deliberately misconfigured. It is for local
  and CI testing only — never expose it to a network.
- Test any SSH or firewall change against a machine where you have console access first.

## Roadmap

- [x] v0.1 foundation & first checks
- [x] v0.2 check catalog
- [x] v0.3 command-based checks
- [x] v0.4 scoring & reports
- [x] v0.5 profiles & exceptions
- [x] v0.6 Ansible remediation
- [x] v1.0 release

## License

MIT
