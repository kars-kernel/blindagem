# Project status

Last updated: 2026-12-24, on branch `fix/ci-e2e`.

## Where it stands

The tool is complete and released: 29 checks, scoring with coverage, JSON and HTML reports,
profiles and exceptions, Ansible remediation, offline auditing and a single-file build.
Repository, tag `v1.0.0` and the release with `blindagem.pyz` are published.

Verified locally on 2026-12-24 with Python 3.11 and 3.12. On `main`, every CI job passes except
"integration and end to end", which fails in `tests/e2e/run.sh`:

| Gate | State |
|---|---|
| `ruff check` / `ruff format --check` | passing |
| `mypy src` | passing |
| `pytest -m "not docker and not pyz"` | 170 passing, 93% coverage |
| `pytest -m docker` (audits, plus the SSH fixes against a real sshd) | 74 passing |
| `ansible-lint` on the generated playbook | passing, profile `production` |
| `ansible-playbook --syntax-check` | passing |
| `blindagem.pyz` build, and `pytest -m pyz` | 3 passing |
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

## Fixed: SSH fixes without effect, and a lock-out

Applying the v1.0.0 playbook to the weak container ended with exit 0 while `sshd -T` still
answered `permitrootlogin yes`: `00-weak.conf` sorts before `10-blindagem.conf`. Where the
settings did take effect, a server whose only key belonged to root was left with no way in.

Two fixes on this branch were reviewed and replaced. `0c9af05` could leave a configuration sshd
refuses to start with, and approved administrators who could not log in. `d99b73d` could activate
pending changes with its restart, and could not undo anything once the connection was lost.

Now the playbook has to run as a regular user with a key and sudo, and proves it with a new
connection. The SSH fixes are one task on the server that undoes its own change.
`5d0dd6c` still skipped that proof with `--skip-tags net` or `-e blindagem_allow_lockout=false`,
and took a server without `pgrep` for one without sshd.

`tests/test_docker_ssh.py` holds 65 cases over real SSH connections. Of the first 49, 41 failed
on `0c9af05`. They include sshd under systemd, as a service and by socket, on Ubuntu 24.04. The
playbook was also applied by hand to Debian 11 and AlmaLinux 9 containers (on AlmaLinux without
the restart).

The limits are in the README, under "Applying the fixes".

## Fixed: `blindagem.pyz` could not find its own files

The task files and the HTML template were looked up with `Path(__file__)`, which finds nothing
inside a zip. `fix` wrote a playbook with 0 tasks and exit 0, `audit --html` crashed, and
`explain` said that nothing had an automated fix. Confirmed on 2026-12-23 in the released
`blindagem-1.0.0.pyz` (sha256 `a7cd2c58...`), with Python 3.12 and 3.14.

They are now read with `importlib.resources`, and finding no task files is an error. The `pyz`
job in CI used to run only `list-checks`; it now also generates a playbook and an HTML report,
and `tests/test_pyz.py` compares both with what the installed package produces.

## To do before showing this to anyone

- [ ] Push `fix/ci-e2e` and confirm the end-to-end job is green in CI.
- [ ] Publish a new release: v1.0.0 has the SSH problems, and its `blindagem.pyz` cannot
      generate fixes or HTML reports.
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
