"""The SSH part of the generated playbook, applied to real containers with a real sshd.

What counts is what the daemon ends up using (``sshd -T``), not what the playbook
wrote. Run with ``pytest -m docker``: it needs Docker, the blindagem-weak image,
ansible-playbook and the community.docker collection.
"""

from __future__ import annotations

import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

pytestmark = pytest.mark.docker

NAME = "blindagem-ssh-test"
DROP_INS = "/etc/ssh/sshd_config.d"
SAFE = {
    "permitrootlogin": "no",
    "passwordauthentication": "no",
    "x11forwarding": "no",
    "maxauthtries": "4",
}
WEAK = {
    "permitrootlogin": "yes",
    "passwordauthentication": "yes",
    "x11forwarding": "yes",
    "maxauthtries": "6",
}


class Server:
    """A throwaway weak container, plus the playbook generated from auditing it."""

    def __init__(self, workdir: Path) -> None:
        self.playbook = workdir / "fix.yml"

    def sh(self, script: str, check: bool = True) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "exec", NAME, "sh", "-c", script],
            capture_output=True,
            text=True,
            timeout=120,
            check=check,
        )

    def effective(self) -> dict[str, str]:
        lines = self.sh("/usr/sbin/sshd -T").stdout.splitlines()
        config = dict(line.split(" ", 1) for line in lines if " " in line)
        return {keyword: config[keyword] for keyword in SAFE}

    def add_key(self, user: str) -> None:
        """Give ``user`` a working key; the private half stays in /root/key."""
        self.sh(
            f"id {user} >/dev/null 2>&1 || useradd -m -s /bin/sh {user}\n"
            "[ -f /root/key ] || ssh-keygen -q -t ed25519 -N '' -f /root/key\n"
            f"home=$(getent passwd {user} | cut -d: -f6)\n"
            "install -d -m 700 -o " + user + ' "$home/.ssh"\n'
            "install -m 600 -o " + user + ' /root/key.pub "$home/.ssh/authorized_keys"'
        )

    def fix(self, *playbook_args: str, only: str = "") -> subprocess.CompletedProcess[str]:
        """Audit, generate the playbook and apply it, as an administrator would."""
        selection = f"--only {only}" if only else "--category ssh"
        self.sh(f"blindagem fix {selection} --profile container -o /tmp/fix.yml")
        self.playbook.write_text(self.sh("cat /tmp/fix.yml").stdout)
        return self.apply(*playbook_args)

    def apply(self, *playbook_args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "ansible-playbook",
                *("-i", f"{NAME},", "-c", "community.docker.docker"),
                *("-e", "skip_service_restart=true"),
                *playbook_args,
                str(self.playbook),
            ],
            capture_output=True,
            text=True,
            timeout=300,
            check=False,
        )

    def login(self, user: str, *options: str) -> subprocess.CompletedProcess[str]:
        """Log in through the real daemon, inside the container."""
        self.sh("mkdir -p /run/sshd; [ -f /run/sshd.pid ] || /usr/sbin/sshd")
        flags = " ".join(["-o BatchMode=yes", "-o StrictHostKeyChecking=no", *options])
        return self.sh(f"ssh {flags} {user}@127.0.0.1 id -un", check=False)


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Server]:
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True, check=False)
    subprocess.run(
        ["docker", "run", "-d", "--name", NAME, "blindagem-weak"], capture_output=True, check=True
    )
    yield Server(tmp_path)
    subprocess.run(["docker", "rm", "-f", NAME], capture_output=True, check=False)


# ---------------------------------------------------------- the settings take effect


def test_the_fix_changes_what_sshd_uses_and_a_second_run_changes_nothing(server: Server):
    server.add_key("admin")
    assert server.effective() == WEAK

    result = server.fix()
    assert result.returncode == 0, result.stdout
    assert server.effective() == SAFE

    rerun = server.apply()
    assert rerun.returncode == 0, rerun.stdout
    assert "changed=0" in rerun.stdout


def test_the_check_mode_preview_works_and_changes_nothing(server: Server):
    server.add_key("admin")
    result = server.fix("--check", "--diff")
    assert result.returncode == 0, result.stdout
    assert server.effective() == WEAK


def test_a_single_tag_applies_only_that_setting(server: Server):
    server.add_key("admin")
    result = server.fix("--tags", "ssh.x11_forwarding")
    assert result.returncode == 0, result.stdout
    assert server.effective() == WEAK | {"x11forwarding": "no"}


def test_a_config_without_include_still_gets_the_settings(server: Server):
    server.add_key("admin")
    server.sh(
        "sed -i '/^Include/d' /etc/ssh/sshd_config\n"
        f"echo 'AllowUsers nobody' > {DROP_INS}/50-dormant.conf"
    )
    result = server.fix()
    assert result.returncode == 0, result.stdout
    assert server.effective() == SAFE
    # Files the daemon was not reading must not come alive as a side effect.
    assert "allowusers" not in server.sh("/usr/sbin/sshd -T").stdout


# ------------------------------------------------- never report success when it is not


def test_an_earlier_drop_in_fails_the_playbook_and_is_named(server: Server):
    server.add_key("admin")
    server.sh(f"echo 'PermitRootLogin yes' > {DROP_INS}/00-aaa.conf")

    result = server.fix()

    assert result.returncode != 0
    assert "00-aaa.conf:1" in result.stdout
    assert server.sh(f"cat {DROP_INS}/00-aaa.conf").stdout == "PermitRootLogin yes\n"


def test_a_daemon_older_than_the_config_is_restarted_on_the_next_run(server: Server):
    """The failed run never got to restart sshd, and the next one changes no file."""
    server.add_key("admin")
    server.sh(f"echo 'PermitRootLogin yes' > {DROP_INS}/00-aaa.conf")
    server.sh("mkdir -p /run/sshd; /usr/sbin/sshd; sleep 1")
    assert server.fix().returncode != 0
    server.sh(f"rm {DROP_INS}/00-aaa.conf")

    result = server.apply()

    assert result.returncode == 0, result.stdout
    assert "RUNNING HANDLER [Restart ssh]" in result.stdout


def test_a_directive_above_the_include_fails_the_playbook_and_is_named(server: Server):
    server.add_key("admin")
    server.sh("sed -i '1i PasswordAuthentication yes' /etc/ssh/sshd_config")
    result = server.fix()
    assert result.returncode != 0
    assert "/etc/ssh/sshd_config:1" in result.stdout


def test_a_match_all_block_fails_the_playbook_and_is_named(server: Server):
    server.add_key("admin")
    server.sh(f"printf 'Match all\\nX11Forwarding yes\\n' > {DROP_INS}/50-match.conf")
    result = server.fix()
    assert result.returncode != 0
    assert "50-match.conf:2" in result.stdout


def test_a_scoped_match_exception_is_reported(server: Server):
    server.add_key("admin")
    server.sh(
        f"printf 'Match User backup\\nPasswordAuthentication yes\\n' > {DROP_INS}/50-match.conf"
    )
    result = server.fix()
    assert result.returncode == 0, result.stdout
    assert server.effective() == SAFE
    assert "50-match.conf:2" in result.stdout


def test_an_already_invalid_config_is_refused_before_any_change(server: Server):
    server.add_key("admin")
    server.sh(f"echo 'NotADirective yes' > {DROP_INS}/50-broken.conf")
    before = server.sh("cat /etc/ssh/sshd_config; ls /etc/ssh/sshd_config.d").stdout
    result = server.fix()
    assert result.returncode != 0
    assert "50-broken.conf" in result.stdout
    assert server.sh("cat /etc/ssh/sshd_config; ls /etc/ssh/sshd_config.d").stdout == before


# ------------------------------------------------------------------------- lock-out


@pytest.mark.parametrize(
    "preparation",
    [
        pytest.param("true", id="no key at all"),
        pytest.param("KEY root", id="only root has a key, and root login is being disabled"),
        pytest.param("KEY toor", id="only a second UID 0 account has a key"),
        pytest.param(
            "KEY admin; echo '# no key yet' > /home/admin/.ssh/authorized_keys",
            id="the file has only a comment",
        ),
        pytest.param("KEY admin; chmod 666 /home/admin/.ssh/authorized_keys", id="unsafe mode"),
        pytest.param("KEY admin; usermod -s /usr/sbin/nologin admin", id="no login shell"),
        pytest.param(
            f"KEY admin; echo 'PubkeyAuthentication no' > {DROP_INS}/50-nokeys.conf",
            id="keys are switched off",
        ),
    ],
)
def test_it_refuses_to_lock_the_administrator_out(server: Server, preparation: str):
    if preparation.startswith("KEY "):
        user, _, preparation = preparation.removeprefix("KEY ").partition("; ")
        server.add_key(user)
    server.sh(preparation or "true")

    result = server.fix()

    assert result.returncode != 0
    assert "locked out" in result.stdout
    assert server.effective() == WEAK
    assert "blindagem.conf" not in server.sh(f"ls {DROP_INS}").stdout


def test_the_key_holder_can_still_log_in_and_the_rest_is_closed(server: Server):
    server.add_key("admin")
    server.add_key("root")
    assert server.login("root", "-i /root/key").stdout.strip() == "root"
    server.sh("kill $(cat /run/sshd.pid)")

    result = server.fix()
    assert result.returncode == 0, result.stdout

    assert server.login("admin", "-i /root/key").stdout.strip() == "admin"
    assert "Permission denied" in server.login("root", "-i /root/key").stderr
    refused = server.login("admin", "-o PubkeyAuthentication=no").stderr
    assert "Permission denied (publickey)" in refused, "the daemon still offers passwords"


# -------------------------------------------------------------- upgrading from 1.0.0


def test_settings_from_1_0_0_move_to_the_new_file(server: Server):
    server.add_key("admin")
    server.sh(
        f"rm {DROP_INS}/00-weak.conf\n"
        "printf 'PermitRootLogin no\\nPasswordAuthentication no\\nMaxAuthTries 4\\n' "
        f"> {DROP_INS}/10-blindagem.conf"
    )
    # Only X11 still fails, so the new playbook knows nothing about the other three.
    result = server.fix()
    assert result.returncode == 0, result.stdout
    assert server.effective() == SAFE
    assert server.sh(f"ls {DROP_INS}").stdout.split() == ["00-blindagem.conf"]


def test_migration_does_not_switch_on_settings_that_had_no_effect(server: Server):
    """1.0.0 wrote them, 00-weak.conf beat them: nobody checked for a lock-out yet."""
    server.sh(f"echo 'PasswordAuthentication no' > {DROP_INS}/10-blindagem.conf")
    result = server.fix(only="ssh.x11_forwarding")
    assert result.returncode == 0, result.stdout
    assert server.effective() == WEAK | {"x11forwarding": "no"}
    assert "10-blindagem.conf" not in server.sh(f"ls {DROP_INS}").stdout


def test_a_hand_edited_1_0_0_file_is_left_alone(server: Server):
    server.add_key("admin")
    content = "PermitRootLogin no\nAllowUsers admin\n"
    server.sh(f"printf '{content}' > {DROP_INS}/10-blindagem.conf")
    result = server.fix()
    assert result.returncode == 0, result.stdout
    assert "10-blindagem.conf" in result.stdout
    assert server.sh(f"cat {DROP_INS}/10-blindagem.conf").stdout == content
    assert "allowusers admin" in server.sh("/usr/sbin/sshd -T").stdout
