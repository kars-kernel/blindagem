# Project status

Last updated: 2026-12-23, on branch `fix/ci-e2e`.

## Where it stands

The tool is complete and released: 29 checks, scoring with coverage, JSON and HTML reports,
profiles and exceptions, Ansible remediation, offline auditing and a single-file build.
Repository, tag `v1.0.0` and the release with `blindagem.pyz` are published.

Verified locally on 2026-12-23 with Python 3.11 and 3.12. On `main`, every CI job passes except
"integration and end to end", which fails in `tests/e2e/run.sh`:

| Gate | State |
|---|---|
| `ruff check` / `ruff format --check` | passing |
| `mypy src` | passing |
| `pytest -m "not docker"` | 153 passing, 93% coverage |
| `pytest -m docker` (weak / hardened containers) | 9 passing |
| `ansible-lint` on the generated playbook | passing, profile `production` |
| `ansible-playbook --syntax-check` | passing |
| `blindagem.pyz` build and run | passing |
| `tests/e2e/run.sh` | passing after the fix below |

## Fixed: the end-to-end run

The last three runs on `main` failed at `tests/e2e/run.sh`. The images ship without apt lists,
so `updates.pending` answered `error` in the first audit. The playbook then ran `apt update`,
and packages that had been outdated all along turned that into `fail`, which the script counts
as a regression. The oldest of the three also required the score to rise after the playbook
alone, which the critical cap makes impossible; `555e559` had already fixed that part.

The result depended on the age of `python:3.12-slim`: green right after Docker Hub rebuilds it,
red once any package has an update. The CI logs have expired, so the cause was confirmed by
reproducing it: `python:3.12.13-slim-trixie` fails with "checks that now fail and did not
before: ['updates.pending']", and the base published on 2026-12-23 passes.

`run.sh` now refreshes the lists before the first audit. The assertions did not change. Both
bases pass locally; **CI has not run on this branch yet**, because it has not been pushed.

## Fixed: the single-file build

This job was green in September but would have failed on the next push. `typer` 0.29.0, released
2026-11-09, depends on `pydantic`, and its C extension cannot be imported from inside a zip, so
`blindagem.pyz` crashed on start. `typer` is now capped below 0.29.

## Open item: SSH fixes can have no effect

The playbook writes its settings to `sshd_config.d/10-blindagem.conf`. OpenSSH keeps the first
value it reads, so any drop-in that sorts earlier wins. In the weak container `00-weak.conf`
does, and `ssh.root_login`, `ssh.password_auth`, `ssh.max_auth_tries` and `ssh.x11_forwarding`
still fail after the playbook reports them as changed. The end-to-end run does not catch this:
it only asks for fewer failures, not for every automated finding to be gone.

## To do before showing this to anyone

- [ ] Push `fix/ci-e2e` and confirm the end-to-end job is green in CI.
- [ ] Make the SSH fixes win over earlier drop-ins (above), and assert it in the end-to-end run.
- [ ] Record `docs/screenshots/demo.gif` and uncomment the image line in `README.md`
      (instructions in `docs/screenshots/README.md`).
- [x] Fill the "Before and after" table in both READMEs with the real numbers.
- [ ] Write the "What I learned" section: three to five things that actually surprised you.
      Good candidates from this build: why the first value wins in `sshd_config`, why an
      empty apt cache is a dangerous "pass", and why remediation has to be a separate artifact.
- [ ] Pin the repository on the GitHub profile.

## Things worth being able to explain in an interview

Pick three or four and be able to talk through them without notes — the project opens the
conversation, but this is what convinces:

- Why `PermitRootLogin no` matters: one guessed password instead of a key, and every action
  logged as "root" with no way to tell who did it.
- What a SUID binary is and why an unexpected one is a backdoor.
- What ASLR does and why a fixed memory layout turns a crash into a reliable exploit.
- Why the audit is read-only and remediation is a separate, reviewable playbook.
- Why `skip` and `error` are excluded from the score instead of counting as passes.
