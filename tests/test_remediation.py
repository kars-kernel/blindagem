"""The generated playbook: only what failed, and never a lock-out."""

from __future__ import annotations

import yaml

from blindagem.config import Config
from blindagem.remediation import ansible
from blindagem.runner import run


def test_playbook_is_valid_yaml_with_one_play(rootfs, make_host):
    playbook, _automated, _manual = ansible.build(run(make_host()))
    parsed = yaml.safe_load(playbook)
    assert len(parsed) == 1
    assert parsed[0]["hosts"] == "all"
    assert parsed[0]["become"] is True


def test_playbook_only_contains_failing_checks(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\nX11Forwarding no\n")
    report = run(make_host(), only=["ssh.root_login", "ssh.x11_forwarding"])
    playbook, automated, _manual = ansible.build(report)
    assert automated == ["ssh.root_login"]
    assert "PermitRootLogin no" in playbook
    assert "X11Forwarding no" not in playbook


def test_every_task_carries_its_check_id_and_category_tags(rootfs, make_host):
    report = run(make_host())
    playbook, _automated, _manual = ansible.build(report)
    tasks = yaml.safe_load(playbook)[0]["tasks"]
    tagged = [t for t in tasks if "always" not in t.get("tags", [])]
    assert tagged, "expected at least one remediation task"
    for task in tagged:
        assert len(task["tags"]) >= 2, f"{task['name']} needs both an id and a category tag"


def test_ssh_tasks_validate_the_config_before_writing(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")
    playbook, _a, _m = ansible.build(run(make_host(), only=["ssh.root_login"]))
    assert "validate: /usr/sbin/sshd -t -f %s" in playbook


def test_lockout_guard_comes_before_the_risky_task(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PasswordAuthentication yes\n")
    playbook, _a, _m = ansible.build(run(make_host(), only=["ssh.password_auth"]))
    assert playbook.index("Refuse to lock the administrator out") < playbook.index(
        "Require SSH keys instead of passwords"
    )


def test_no_lockout_guard_when_nothing_risky_is_fixed(rootfs, make_host):
    (rootfs / "proc/sys/kernel/randomize_va_space").write_text("0\n")
    playbook, _a, _m = ansible.build(run(make_host(), only=["kernel.aslr"]))
    assert "Refuse to lock the administrator out" not in playbook


def test_risky_manual_fixes_are_listed_but_not_generated(rootfs, make_host):
    with (rootfs / "etc/passwd").open("a") as handle:
        handle.write("toor:x:0:0::/root:/bin/sh\n")
    report = run(make_host(), only=["accounts.extra_uid0"])
    playbook, automated, manual = ansible.build(report)
    assert automated == []
    assert manual == ["accounts.extra_uid0"]
    assert "accounts.extra_uid0" in playbook  # as a comment for the administrator
    assert "userdel" not in playbook.split("tasks:")[1]


def test_upgrading_packages_never_runs_by_accident(rootfs, make_host):
    tasks = yaml.safe_load((ansible.TASKS_DIR / "updates.pending.yml").read_text())
    assert "never" in tasks[0]["tags"]


def test_service_tasks_can_be_skipped_where_there_is_no_systemd(rootfs, make_host):
    playbook, _a, _m = ansible.build(run(make_host()))
    handler = yaml.safe_load(playbook)[0]["handlers"][0]
    assert "skip_service_restart" in handler["when"]


def test_a_clean_system_produces_a_playbook_that_does_nothing(rootfs, make_host):
    report = run(make_host(), Config(profile="container"), only=["ssh.root_login"])
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin no\n")
    report = run(make_host(), only=["ssh.root_login"])
    playbook, automated, manual = ansible.build(report)
    assert (automated, manual) == ([], [])
    assert yaml.safe_load(playbook)[0]["tasks"][0]["ansible.builtin.debug"]


def test_every_task_file_matches_a_real_check():
    from blindagem import registry

    known = {meta.id for meta in registry.all_meta()}
    assert ansible.available_tasks() <= known


def test_write_also_emits_requirements(rootfs, make_host, tmp_path):
    path, _a, _m = ansible.write(run(make_host()), tmp_path / "fix.yml")
    requirements = yaml.safe_load((path.parent / "requirements.yml").read_text())
    names = {c["name"] for c in requirements["collections"]}
    assert "ansible.posix" in names


def test_generated_playbook_satisfies_ansible_lint_basics(rootfs, make_host):
    """Guard the rules ansible-lint applies in CI, so they fail here first.

    These three cost a red pipeline once: a play or handler name in lowercase
    (name[casing]) and a comment line over 160 characters (yaml[line-length]).
    """
    playbook, _automated, _manual = ansible.build(run(make_host()))

    for number, line in enumerate(playbook.splitlines(), start=1):
        assert len(line) <= 160, f"line {number} is {len(line)} characters long"

    play = yaml.safe_load(playbook)[0]
    names = [play["name"]]
    names += [handler["name"] for handler in play.get("handlers", [])]
    names += [task["name"] for task in play["tasks"]]
    for name in names:
        assert name[0].isupper(), f"'{name}' has to start with a capital letter"


def test_every_notify_points_at_a_real_handler(rootfs, make_host):
    playbook, _automated, _manual = ansible.build(run(make_host()))
    play = yaml.safe_load(playbook)[0]
    handlers = {handler["name"] for handler in play.get("handlers", [])}
    for task in play["tasks"]:
        if "notify" in task:
            assert task["notify"] in handlers, f"{task['name']} notifies an unknown handler"


def test_task_files_all_use_capitalised_names():
    for path in sorted(ansible.TASKS_DIR.iterdir(), key=lambda entry: entry.name):
        for task in yaml.safe_load(path.read_text()):
            assert task["name"][0].isupper(), f"{path.name}: '{task['name']}'"


def _ssh_playbook(rootfs, make_host, *only: str) -> list[dict]:
    (rootfs / "etc/ssh/sshd_config").write_text(
        "PermitRootLogin yes\nPasswordAuthentication yes\nX11Forwarding yes\n"
    )
    playbook, _automated, _manual = ansible.build(run(make_host(), only=list(only)))
    return yaml.safe_load(playbook)[0]["tasks"]


def test_ssh_settings_are_verified_after_the_last_one_is_written(rootfs, make_host):
    tasks = _ssh_playbook(rootfs, make_host, "ssh.root_login", "ssh.x11_forwarding")
    names = [task["name"] for task in tasks]
    verify = names.index("Refuse to report success while sshd uses another value")
    assert verify > names.index("Disable SSH root login")
    assert verify > names.index("Disable SSH X11 forwarding")
    assert tasks[verify]["loop"] == ["PermitRootLogin no", "X11Forwarding no"]


def test_ssh_support_tasks_run_with_any_of_the_ssh_tags(rootfs, make_host):
    """'--tags ssh.x11_forwarding' has to verify too, and '--tags kernel' must not."""
    tasks = _ssh_playbook(rootfs, make_host, "ssh.root_login", "ssh.x11_forwarding")
    verify = next(t for t in tasks if t["name"].startswith("Refuse to report success"))
    assert set(verify["tags"]) == {"ssh", "ssh.root_login", "ssh.x11_forwarding"}


def test_no_ssh_support_tasks_without_an_ssh_setting(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").chmod(0o644)
    (rootfs / "proc/sys/kernel/randomize_va_space").write_text("0\n")
    report = run(make_host(), only=["kernel.aslr", "ssh.config_perms"])
    playbook, automated, _manual = ansible.build(report)
    assert sorted(automated) == ["kernel.aslr", "ssh.config_perms"]
    assert "sshd -T" not in playbook


def test_a_root_key_does_not_count_when_root_login_is_being_disabled(rootfs, make_host):
    def root_counts(*only: str) -> str:
        guard = _ssh_playbook(rootfs, make_host, *only)[0]
        return guard["environment"]["BLINDAGEM_ROOT_COUNTS"]

    assert root_counts("ssh.password_auth") == "yes"
    assert root_counts("ssh.password_auth", "ssh.root_login") == "no"
