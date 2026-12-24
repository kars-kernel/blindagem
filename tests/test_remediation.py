"""The generated playbook: only what failed, and never a lock-out."""

from __future__ import annotations

import re

import yaml

from blindagem.config import Config
from blindagem.remediation import ansible
from blindagem.runner import run

from .conftest import ok, output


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
    assert "PermitRootLogin=no" in playbook
    assert "X11Forwarding no" not in playbook


def test_every_task_carries_its_check_id_and_category_tags(rootfs, make_host):
    report = run(make_host())
    playbook, _automated, _manual = ansible.build(report)
    tasks = yaml.safe_load(playbook)[0]["tasks"]
    tagged = [t for t in tasks if "always" not in t.get("tags", [])]
    assert tagged, "expected at least one remediation task"
    for task in tagged:
        if "ssh" in task["tags"]:
            continue  # one block for all the SSH fixes, on purpose
        assert len(task["tags"]) >= 2, f"{task['name']} needs both an id and a category tag"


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


def test_task_files_all_use_capitalised_names():
    for path in sorted(ansible.TASKS_DIR.iterdir(), key=lambda entry: entry.name):
        for task in yaml.safe_load(path.read_text()):
            assert task["name"][0].isupper(), f"{path.name}: '{task['name']}'"


def _names(playbook: str) -> list[str]:
    return [task["name"] for task in yaml.safe_load(playbook)[0]["tasks"]]


def _build(make_host, *only: str) -> str:
    return ansible.build(run(make_host(), only=list(only)))[0]


ACCESS_CHECK = "Check that you can do without root and password logins"
SSH_TASK = "Harden the SSH configuration, or leave it as it was"


def test_the_ssh_task_holds_only_the_selected_settings(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\nX11Forwarding yes\n")
    playbook = _build(make_host, "ssh.root_login")
    task = next(t for t in yaml.safe_load(playbook)[0]["tasks"] if t["name"] == SSH_TASK)
    assert task["environment"]["SETTINGS"] == "PermitRootLogin=no"
    assert task["tags"] == ["ssh"]


def test_access_is_checked_first_then_ssh_then_the_rest(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PasswordAuthentication yes\n")
    (rootfs / "etc/shadow").chmod(0o644)
    names = _names(_build(make_host, "ssh.password_auth", "perms.shadow"))
    assert names.index(ACCESS_CHECK) < names.index(SSH_TASK) < len(names) - 1


def test_ssh_and_the_firewall_each_have_their_own_access_check(rootfs, make_host):
    """With one check for both, skipping either tag would skip it for the other too."""
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")
    host = make_host({("ufw", "status"): ok(output("ufw-inactive.txt"))})
    playbook, _automated, _manual = ansible.build(run(host))
    tasks = yaml.safe_load(playbook)[0]["tasks"]
    tags = [task["tags"] for task in tasks if task["name"] == ACCESS_CHECK]
    assert tags == [["ssh"], ["net.firewall_active", "net"]]


def test_switches_are_read_as_yes_or_no():
    """``-e name=false`` arrives as text, and any text that is not empty counts as true."""
    entries = [*ansible.TASKS_DIR.iterdir(), *ansible.PARTS_DIR.iterdir()]
    text = "\n".join(entry.read_text() for entry in entries)
    uses = re.findall(r"(?:skip_service_restart|blindagem_allow_lockout) \|.*", text)
    assert len(uses) == 6
    for use in uses:
        assert "| default(false) | bool)" in use


def test_no_access_check_when_no_way_in_is_closed(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("X11Forwarding yes\n")
    names = _names(_build(make_host, "ssh.x11_forwarding"))
    assert SSH_TASK in names
    assert ACCESS_CHECK not in names


def test_no_placeholder_is_left_in_the_playbook(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")
    assert "@settings@" not in _build(make_host)
    assert "@tags@" not in _build(make_host)


def test_permissions_are_fixed_before_the_settings(rootfs, make_host):
    (rootfs / "etc/ssh/sshd_config").write_text("PermitRootLogin yes\n")
    (rootfs / "etc/ssh/sshd_config").chmod(0o644)
    names = _names(_build(make_host, "ssh.root_login", "ssh.config_perms"))
    assert names.index("Let only root write the SSH configuration") < names.index(SSH_TASK)


def test_the_header_does_not_suggest_what_the_playbook_refuses(make_host):
    assert "--tags <category>" in _build(make_host)
    assert "check id or" not in _build(make_host)
