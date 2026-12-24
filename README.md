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
- **`fix -o fix.yml`** builds an Ansible playbook from what actually failed, tagged per category
  and, except for SSH, per check, with guards that refuse to lock you out.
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

First open a second SSH session to the server and leave it open until you have checked that you
can still log in.

```bash
blindagem fix -o fix.yml                              # everything that failed
blindagem fix --skip ssh.x11_forwarding -o fix.yml    # or a selection: --only, --skip, --category
ansible-playbook -i myserver, -u alice fix.yml --check --diff
ansible-playbook -i myserver, -u alice fix.yml
```

`alice` has to be a regular user who logs in with an SSH key and has sudo. When the playbook is
about to disable root or password logins, or turn on the firewall, it first logs in once more
with nothing but the key. If that works, you do not need what it is about to close. If you
connect as root, with a password or without SSH, it stops before changing anything. Use your own
permanent key, from the place you administer the server from: that is what gets proven. With
console access you can skip this: `-e blindagem_allow_lockout=true`.

The SSH fixes are one task that runs on the server:

1. It tries the new settings with `sshd -T -o ...`, without writing anything.
2. It writes `/etc/ssh/sshd_config.d/00-blindagem.conf` and checks what sshd would use with all
   the files in place.
3. It restarts sshd and checks that a new daemon took over.

If step 2 or 3 fails, that file goes back to what it was, even if the connection is lost in the
middle. It is the only file these steps change. The fix for `ssh.config_perms` is not part of
this: it is a separate task that runs before, and the permissions it sets on `sshd_config` and
`sshd_config.d` stay even if the rest fails.

It refuses to start when:

- a file in `/etc/ssh` changed after sshd started. A restart would activate that change too, so
  restart sshd yourself and check that you can still log in. Only modification times are
  compared: a file that keeps an old one (`cp -p`, `rsync -a`) goes unnoticed;
- more than one sshd is running. Many connections coming in at the same moment can look like
  that: run it again;
- logins need a second factor through keyboard-interactive. Leave out `ssh.password_auth`, with
  `--skip`, to apply the rest.

`--check` only covers step 1: whether another file wins over the new one shows in the real run.
SSH fixes cannot be picked with `--tags ssh.root_login`; choose them when generating the
playbook. `--tags ssh` works.

What it does not cover:

- The login proves that you get in now, from where you are. A key with `from=` or
  `expiry-time=`, a short-lived certificate or the key of an automation account passes too, and
  so does an account that expires tomorrow.
- The playbook logs in again after the restart. If only that fails, the settings stay: use the
  session you have open to delete `00-blindagem.conf` and restart sshd. Closed ports in the
  firewall are not undone either.
- If no sshd comes back, the playbook says so: "NO SSHD IS RUNNING". With both SSH multiplexing
  and pipelining turned off, Ansible needs a new connection to deliver that message, so all you
  see is `UNREACHABLE`. By default multiplexing is on.
- Options on the sshd command line (`sshd -o ...`) win over every file, and neither the audit nor
  the playbook sees them. Changes to included files outside `/etc/ssh` are not noticed.
- `Match` blocks are checked for root and for the account you connect with. The others are
  listed, not judged.
- Tested with an init script (Debian) and with systemd, both as a service and through a socket
  (Ubuntu 24.04). On AlmaLinux 9 only without the restart.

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
