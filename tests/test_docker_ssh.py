"""The SSH part of the generated playbook, applied to real containers with a real sshd.

What counts is what the daemon does afterwards, not what the playbook wrote, and that a
playbook that fails leaves /etc/ssh exactly as it was.

Run with ``pytest -m docker``: it needs Docker, the blindagem-weak image, ansible-playbook
and the community.docker collection.
"""

from __future__ import annotations

import os
import subprocess
from collections.abc import Iterator
from pathlib import Path

import pytest

pytestmark = pytest.mark.docker

IMAGE = os.environ.get("BLINDAGEM_WEAK_IMAGE", "blindagem-weak")
NAME = f"blindagem-ssh-{os.getpid()}"
DROP_INS = "/etc/ssh/sshd_config.d"
KEYS = "/home/admin/.ssh/authorized_keys"
KEYWORDS = ("permitrootlogin", "passwordauthentication", "x11forwarding", "maxauthtries")
SAFE = dict(zip(KEYWORDS, ("no", "no", "no", "4"), strict=True))
WEAK = dict(zip(KEYWORDS, ("yes", "yes", "yes", "6"), strict=True))
ADMIN = ("-e", "blindagem_admin_user=admin")


class Server:
    """A throwaway weak container, plus the playbook generated from auditing it."""

    def __init__(self, workdir: Path) -> None:
        self.playbook = workdir / "fix.yml"

    def sh(self, script: str, check: bool = True) -> str:
        command = ["docker", "exec", NAME, "sh", "-c", script]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        assert result.returncode == 0 or not check, result.stdout + result.stderr
        return result.stdout + result.stderr

    def drop_in(self, name: str, *lines: str) -> None:
        self.sh(f"cat > {DROP_INS}/{name} <<'EOF'\n" + "\n".join(lines) + "\nEOF")

    def add_admin(self) -> None:
        """A regular user who can log in with /root/key and use sudo."""
        self.sh(
            "useradd -m -s /bin/sh admin\n"
            "echo 'admin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/admin\n"
            "ssh-keygen -q -t ed25519 -N '' -f /root/key\n"
            "install -d -m 700 -o admin -g admin /home/admin/.ssh\n"
            f"install -m 600 -o admin -g admin /root/key.pub {KEYS}"
        )

    def give_root_the_key(self) -> None:
        self.sh(
            "install -d -m 700 /root/.ssh; install -m 600 /root/key.pub /root/.ssh/authorized_keys"
        )

    def fix(self, *playbook_args: str, only: str = "", category: str = "ssh") -> bool:
        """Audit, generate the playbook and apply it. True if it reports success."""
        selection = f"--only {only}" if only else f"--category {category}"
        self.sh(f"blindagem fix {selection} -o /tmp/fix.yml")
        self.playbook.write_text(self.sh("cat /tmp/fix.yml"))
        return self.apply(*playbook_args)

    def apply(self, *playbook_args: str) -> bool:
        connection = ("-i", f"{NAME},", "-c", "community.docker.docker")
        command = ["ansible-playbook", *connection, *playbook_args, str(self.playbook)]
        result = subprocess.run(
            command,
            env=os.environ | {"ANSIBLE_PIPELINING": "1"},  # several times faster
            capture_output=True,
            text=True,
            timeout=90,
            check=False,
        )
        self.output = result.stdout + result.stderr
        return result.returncode == 0

    def effective(self) -> dict[str, str]:
        lines = self.sh("/usr/sbin/sshd -T").splitlines()
        config = dict(line.split(" ", 1) for line in lines if " " in line)
        return {keyword: config[keyword] for keyword in KEYWORDS}

    def etc_ssh(self) -> str:
        """Hash, mode, owner and link target of everything under /etc/ssh."""
        return self.sh(
            "cd /etc/ssh; find . -printf '%p %m %u %g %l\\n' | sort\n"
            "find . -type f -exec sha256sum {} + | sort"
        )

    def login(self, user: str, *options: str) -> str:
        """Try to log in through the running daemon; the user name back means success."""
        flags = " ".join(["-i /root/key -o BatchMode=yes -o StrictHostKeyChecking=no", *options])
        return self.sh(f"ssh {flags} {user}@127.0.0.1 id -un 2>&1 | tail -1", check=False).strip()


@pytest.fixture
def server(tmp_path: Path) -> Iterator[Server]:
    # NET_ADMIN is for ufw, and only reaches the container's own network namespace.
    options = ["-d", "--name", NAME, "--cap-add", "NET_ADMIN"]
    subprocess.run(["docker", "run", *options, IMAGE], capture_output=True, check=True)
    try:
        yield Server(tmp_path)
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True, check=False)


@pytest.fixture
def ready(server: Server) -> Server:
    """The usual case: there is an administrator, and the daemon is running."""
    server.add_admin()
    server.sh("service ssh start")
    return server


# ---------------------------------------------------------------- it takes effect


def test_the_running_daemon_ends_up_hardened_and_the_admin_gets_in(ready: Server):
    ready.give_root_the_key()
    assert (ready.effective(), ready.login("root")) == (WEAK, "root")

    assert ready.fix(*ADMIN), ready.output

    assert ready.effective() == SAFE
    assert ready.login("admin") == "admin"
    assert "Permission denied" in ready.login("root")
    assert ready.login("admin", "-o PubkeyAuthentication=no").endswith("(publickey).")


def test_a_second_run_writes_nothing_new(ready: Server):
    assert ready.fix(*ADMIN), ready.output
    before = ready.etc_ssh()
    assert ready.apply(*ADMIN), ready.output
    assert ready.etc_ssh() == before


def test_the_check_mode_preview_changes_nothing(ready: Server):
    before = ready.etc_ssh()
    assert ready.fix("--check", "--diff", *ADMIN), ready.output
    assert "+PermitRootLogin no" in ready.output
    assert ready.etc_ssh() == before


def test_settings_from_an_earlier_run_stay(ready: Server):
    """The second audit only reports X11, so its playbook knows nothing about the rest."""
    ready.sh(f"rm {DROP_INS}/00-weak.conf")
    ready.drop_in("00-blindagem.conf", "PermitRootLogin no", "PasswordAuthentication no")
    assert ready.fix(*ADMIN, only="ssh.x11_forwarding"), ready.output
    assert ready.effective() == SAFE | {"maxauthtries": "6"}


def test_a_stricter_value_is_not_loosened(ready: Server):
    ready.sh(f"blindagem fix --only ssh.max_auth_tries -o /tmp/fix.yml; rm {DROP_INS}/00-weak.conf")
    ready.playbook.write_text(ready.sh("cat /tmp/fix.yml"))
    ready.drop_in("50-site.conf", "MaxAuthTries 2")
    assert ready.apply(), ready.output
    assert ready.effective()["maxauthtries"] == "2"


def test_a_config_without_include_gets_only_our_file(ready: Server):
    ready.sh("sed -i '/^Include/d' /etc/ssh/sshd_config")
    ready.drop_in("50-dormant.conf", "AllowUsers nobody")
    assert ready.fix(*ADMIN), ready.output
    assert ready.effective() == SAFE
    assert "allowusers" not in ready.sh("/usr/sbin/sshd -T")


def test_the_1_0_0_file_is_left_alone_and_mentioned(ready: Server):
    ready.drop_in("10-blindagem.conf", "PermitRootLogin no")
    assert ready.fix(*ADMIN), ready.output
    assert ready.sh(f"cat {DROP_INS}/10-blindagem.conf") == "PermitRootLogin no\n"
    assert "10-blindagem.conf" in ready.output


@pytest.mark.parametrize(
    "line", ["PermitRootLogin no # comment", "PermitRootLogin prohibit-password"]
)
def test_a_1_0_0_setting_keeps_working(ready: Server, line: str):
    ready.sh(f"rm {DROP_INS}/00-weak.conf; echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config")
    ready.drop_in("10-blindagem.conf", line)
    before = ready.effective()["permitrootlogin"]
    assert ready.fix(*ADMIN, only="ssh.x11_forwarding"), ready.output
    assert ready.effective()["permitrootlogin"] == before != "yes"


def test_a_lowercase_directive_in_our_file_is_replaced(ready: Server):
    ready.drop_in("00-blindagem.conf", "permitrootlogin yes")
    assert ready.fix(*ADMIN), ready.output
    assert ready.effective() == SAFE


# --------------------------------------------------- all or nothing, and never silent


@pytest.mark.parametrize(
    ("name", "lines", "named"),
    [
        pytest.param("00-aaa.conf", ["permitrootlogin yes"], "00-aaa.conf:1", id="earlier drop-in"),
        pytest.param(
            "50-x.conf", ["Match all", "X11Forwarding yes"], "50-x.conf:2", id="Match all"
        ),
        pytest.param(
            "50-x.conf",
            ["Match User root", "PermitRootLogin=yes"],
            "root permitrootlogin yes",
            id="Match User root",
        ),
        pytest.param(
            "50-x.conf",
            ["Match User root", "Include /etc/ssh/extra.conf"],
            "root permitrootlogin yes",
            id="Include inside a Match",
        ),
        pytest.param(
            "50-x.conf",
            ["AuthenticationMethods publickey,password"],
            "AuthenticationMethods cannot be satisfied",
            id="invalid only when combined",
        ),
        pytest.param("50-x.conf", ["NotADirective yes"], "50-x.conf", id="already invalid"),
    ],
)
def test_what_defeats_the_fix_is_named_and_nothing_changes(
    ready: Server, name: str, lines: list[str], named: str
):
    ready.sh("echo 'PermitRootLogin yes' > /etc/ssh/extra.conf")
    ready.drop_in(name, *lines)
    before = ready.etc_ssh()

    assert not ready.fix(*ADMIN)

    assert named in ready.output
    assert ready.etc_ssh() == before


def test_a_directive_above_the_include_is_named_and_nothing_changes(ready: Server):
    ready.sh("sed -i '1i PasswordAuthentication yes' /etc/ssh/sshd_config")
    before = ready.etc_ssh()
    assert not ready.fix(*ADMIN)
    assert "/etc/ssh/sshd_config:1 " in ready.output
    assert ready.etc_ssh() == before


def test_a_daemon_that_does_not_restart_is_not_a_success(ready: Server):
    """Stopped by hand and started without a pid file, so the init script cannot stop it."""
    ready.sh("service ssh stop; /usr/sbin/sshd -o PidFile=none; sleep 1")
    before = ready.etc_ssh()
    assert not ready.fix(*ADMIN)
    assert "did not replace the running sshd" in ready.output
    assert ready.etc_ssh() == before


def test_a_failure_elsewhere_does_not_leave_the_old_daemon_running(ready: Server):
    ready.give_root_the_key()
    ready.sh("blindagem fix --category ssh -o /tmp/fix.yml")
    failing = "    - name: Fail after SSH\n      ansible.builtin.command: /bin/false\n"
    ready.playbook.write_text(ready.sh("cat /tmp/fix.yml").rstrip("\n") + "\n\n" + failing)
    assert not ready.apply(*ADMIN)
    assert ready.effective() == SAFE
    assert "Permission denied" in ready.login("root")


def test_match_blocks_for_others_are_mentioned(ready: Server):
    ready.drop_in("50-x.conf", "Match User backup", "PasswordAuthentication yes")
    assert ready.fix(*ADMIN), ready.output
    assert "Match User backup" in ready.output


# ------------------------------------------------------------------ what is selected


@pytest.mark.parametrize("option", ["--tags", "--skip-tags"])
def test_choosing_ssh_checks_by_tag_is_refused(ready: Server, option: str):
    before = ready.etc_ssh()
    assert not ready.fix(option, "ssh.password_auth", *ADMIN)
    assert "blindagem fix --only" in ready.output
    assert ready.etc_ssh() == before


def test_unrelated_fixes_do_not_need_an_administrator(server: Server):
    assert server.fix("--tags", "permissions", category="ssh,permissions"), server.output
    assert server.sh("stat -c %a /etc/shadow").strip() == "640"
    assert server.effective() == WEAK


# ------------------------------------------------------- other ways in for a password


def test_keyboard_interactive_does_not_keep_passwords_alive(ready: Server):
    ready.sh("sed -i '/^KbdInteractive/d' /etc/ssh/sshd_config")
    ready.drop_in("00-weak.conf", "PasswordAuthentication no")
    ready.sh("service ssh restart")
    assert "keyboard-interactive" in ready.login("admin", "-o PubkeyAuthentication=no")
    assert ready.fix(*ADMIN), ready.output
    assert ready.login("admin", "-o PubkeyAuthentication=no").endswith("(publickey).")


def test_keyboard_interactive_as_a_second_factor_is_kept(ready: Server):
    ready.sh("sed -i '/^KbdInteractive/d' /etc/ssh/sshd_config")
    ready.drop_in("50-2fa.conf", "AuthenticationMethods publickey,keyboard-interactive")
    assert ready.fix(*ADMIN), ready.output
    assert ready.effective() == SAFE
    assert "kbdinteractiveauthentication yes" in ready.sh("/usr/sbin/sshd -T")
    assert "second factor" in ready.output


def test_a_drop_in_directory_open_to_everyone_is_closed(ready: Server):
    ready.sh(f"chmod 600 /etc/ssh/sshd_config; chmod 777 {DROP_INS}; chmod 666 {DROP_INS}/*")
    assert ready.fix(*ADMIN), ready.output
    assert ready.sh(f"stat -c %a {DROP_INS} {DROP_INS}/00-weak.conf").split() == ["755", "644"]
    assert "Read the files there" in ready.output


def test_the_firewall_opens_every_port_sshd_listens_on(ready: Server):
    ready.drop_in("50-port.conf", "Port 2222", "ListenAddress 0.0.0.0:2022")
    ready.sh("apt-get update -qq && apt-get install -qq ufw 2>&1")
    assert ready.fix(*ADMIN, only="net.firewall_active"), ready.output
    rules = ready.sh("ufw status")
    assert "Status: active" in rules
    assert "2222/tcp" in rules
    assert "2022/tcp" in rules


# ------------------------------------------------------------------------- lock-out


def test_without_an_administrator_it_refuses_and_explains(ready: Server):
    before = ready.etc_ssh()
    assert not ready.fix()
    assert "blindagem_admin_user=" in ready.output
    assert ready.etc_ssh() == before


def test_the_old_key_file_variable_is_refused(ready: Server):
    ready.give_root_the_key()
    before = ready.etc_ssh()
    assert not ready.fix(*ADMIN, "-e", "blindagem_authorized_keys=/root/.ssh/authorized_keys")
    assert "blindagem_authorized_keys" in ready.output
    assert ready.etc_ssh() == before


@pytest.mark.parametrize(
    ("break_it", "reason"),
    [
        pytest.param("userdel admin", "does not exist", id="no such account"),
        pytest.param("usermod -o -u 0 admin", "UID 0", id="another root"),
        pytest.param("usermod -s /usr/sbin/nologin admin", "shell", id="nologin"),
        pytest.param("usermod -s /bin/missing admin", "shell", id="shell does not exist"),
        pytest.param("usermod -e 2020-01-01 admin", "expired", id="account expired"),
        pytest.param("chage -d 2020-01-01 -M 30 admin", "password", id="password expired"),
        pytest.param("chage -d 0 admin", "password", id="password change is due"),
        pytest.param("echo admin:x | chpasswd; usermod -L admin", "locked", id="account locked"),
        pytest.param("rm /etc/sudoers.d/admin", "sudo", id="no sudo"),
        pytest.param(
            "echo 'admin ALL=(ALL) ALL' > /etc/sudoers.d/admin",
            "sudo",
            id="sudo asks no-password user",
        ),
        pytest.param(f"echo 'DenyUsers adm*' > {DROP_INS}/50-x.conf", "DenyUsers", id="DenyUsers"),
        pytest.param(
            f"echo 'AllowUsers bob' > {DROP_INS}/50-x.conf", "AllowUsers", id="AllowUsers"
        ),
        pytest.param(
            f"echo 'AllowGroups ops' > {DROP_INS}/50-x.conf", "AllowGroups", id="AllowGroups"
        ),
        pytest.param(
            f"printf 'Match User admin\\nPubkeyAuthentication no\\n' > {DROP_INS}/50-x.conf",
            "keys",
            id="Match turns keys off",
        ),
        pytest.param(f"rm {KEYS}", "key", id="no key"),
        pytest.param(f"echo '# not yet: ssh-ed25519' > {KEYS}", "key", id="only a comment"),
        pytest.param(f"echo 'ssh-ed25519 garbage' > {KEYS}", "key", id="not a key"),
        pytest.param(f"sed -i 's/^/command=\"true\" /' {KEYS}", "key", id="forced command"),
        pytest.param(f"sed -i 's/^/from=\"10.9.9.9\" /' {KEYS}", "key", id="from another address"),
        pytest.param(f"sed -i 's/^/expiry-time=\"20200101\" /' {KEYS}", "key", id="expired key"),
        pytest.param(f"chmod 666 {KEYS}", "key", id="others can write the file"),
        pytest.param(
            f"mv {KEYS} /tmp/k; chmod 666 /tmp/k; ln -s /tmp/k {KEYS}",
            "key",
            id="link to an open file",
        ),
        pytest.param(f"rm {KEYS}; mkfifo -m 600 {KEYS}; chown admin {KEYS}", "key", id="FIFO"),
        pytest.param(f"ln -sf /dev/zero {KEYS}", "key", id="link to /dev/zero"),
    ],
)
def test_an_administrator_who_could_not_get_in_is_refused(
    ready: Server, break_it: str, reason: str
):
    ready.sh(break_it)
    before = ready.etc_ssh()

    assert not ready.fix(*ADMIN)

    assert "locked out" in ready.output
    assert reason in ready.output
    assert ready.etc_ssh() == before


def test_a_home_directory_from_the_user_database_is_never_run(ready: Server):
    """LDAP and NSS hand over whatever is in the field, and this runs as root."""
    ready.sh("echo 'eve:x:1500:1500::/x,g;1e touch /root/pwned:/bin/sh' >> /etc/passwd")
    ready.sh("sed -i 's,^AuthorizedKeysFile.*,,' /etc/ssh/sshd_config")
    ready.drop_in("50-x.conf", "AuthorizedKeysFile %h/.ssh/authorized_keys")
    ready.fix(*ADMIN)
    ready.apply("-e", "blindagem_admin_user=eve")
    assert ready.sh("ls /root") == "key\nkey.pub\n"


def test_console_access_can_be_declared(server: Server):
    assert server.fix("-e", "blindagem_allow_lockout=true"), server.output
    assert server.effective() == SAFE
