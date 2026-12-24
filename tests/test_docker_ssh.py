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
KEYWORDS = ("permitrootlogin", "passwordauthentication", "x11forwarding", "maxauthtries")
SAFE = dict(zip(KEYWORDS, ("no", "no", "no", "4"), strict=True))
WEAK = dict(zip(KEYWORDS, ("yes", "yes", "yes", "6"), strict=True))
THROUGH_DOCKER = ("-c", "community.docker.docker", "-e", f"ansible_host={NAME}", "-u", "root")
# These servers are new every time, so nothing about them goes into the real known_hosts.
SSH_OPTIONS = "-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"


class Server:
    """A throwaway weak container, plus the playbook generated from auditing it."""

    def __init__(self, workdir: Path) -> None:
        self.playbook = workdir / "fix.yml"
        self.key = workdir / "key"
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", self.key], check=True)
        template = "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"
        inspect = ["docker", "inspect", "-f", template, NAME]
        self.address = subprocess.check_output(inspect, text=True).strip()
        self.env = (
            os.environ
            | {
                "ANSIBLE_PIPELINING": "1",  # several times faster
                "ANSIBLE_SSH_COMMON_ARGS": SSH_OPTIONS,
                # Addresses are reused, connections to the previous container must not be.
                "ANSIBLE_SSH_CONTROL_PATH": f"/tmp/{NAME}-{workdir.name[-6:]}-%%r",
            }
        )

    def sh(self, script: str, check: bool = True) -> str:
        command = ["docker", "exec", NAME, "sh", "-c", script]
        result = subprocess.run(command, capture_output=True, text=True, timeout=120, check=False)
        assert result.returncode == 0 or not check, result.stdout + result.stderr
        return result.stdout + result.stderr

    def drop_in(self, name: str, *lines: str) -> None:
        self.sh(f"cat > {DROP_INS}/{name} <<'EOF'\n" + "\n".join(lines) + "\nEOF")

    def add_user(self, user: str) -> None:
        """A regular user with sudo and the password 'secret'."""
        self.sh(
            f"useradd -m -s /bin/sh {user}; echo '{user}:secret' | chpasswd\n"
            f"echo '{user} ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/{user}"
        )

    def give_key(self, user: str) -> None:
        public = self.key.with_suffix(".pub").read_text().strip()
        self.sh(
            f"home=$(getent passwd {user} | cut -d: -f6); install -d -m 700 -o {user} $home/.ssh\n"
            f"echo '{public}' > $home/.ssh/authorized_keys; chown {user} $home/.ssh/authorized_keys"
        )

    def generate(self, selection: str = "--category ssh") -> None:
        self.sh(f"blindagem fix {selection} -o /tmp/fix.yml")
        self.playbook.write_text(self.sh("cat /tmp/fix.yml"))

    def apply(self, *args: str, user: str = "admin") -> bool:
        """Run the playbook over SSH, unless the arguments say otherwise. True if it succeeds."""
        connection = ("-i", f"{self.address},", "-u", user, "--private-key", str(self.key))
        return self.run("ansible-playbook", *connection, *args, str(self.playbook))

    def run(self, *command: str) -> bool:
        result = subprocess.run(
            command, env=self.env, capture_output=True, text=True, timeout=90, check=False
        )
        self.output = result.stdout + result.stderr
        return result.returncode == 0

    def fix(self, *args: str, only: str = "", user: str = "admin") -> bool:
        """Audit, generate the playbook and apply it. True if it reports success."""
        self.generate(f"--only {only}" if only else "--category ssh")
        return self.apply(*args, user=user)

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
        flags = [*SSH_OPTIONS.split(), "-i", str(self.key), "-o", "BatchMode=yes", *options]
        self.run("ssh", *flags, f"{user}@{self.address}", "id -un")
        return self.output.strip().splitlines()[-1]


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
    """The usual case: a regular user with a key and sudo, and the daemon is running."""
    server.add_user("admin")
    server.give_key("admin")
    server.sh("service ssh start")
    return server


# ---------------------------------------------------------------- it takes effect


def test_the_running_daemon_ends_up_hardened_and_the_admin_gets_in(ready: Server):
    ready.give_key("root")
    assert (ready.effective(), ready.login("root")) == (WEAK, "root")

    assert ready.fix(), ready.output

    assert ready.effective() == SAFE
    assert ready.login("admin") == "admin"
    assert "Permission denied" in ready.login("root")
    assert ready.login("admin", "-o PubkeyAuthentication=no").endswith("(publickey).")


def test_a_second_run_writes_nothing_new(ready: Server):
    assert ready.fix(), ready.output
    before = ready.etc_ssh()
    assert ready.apply(), ready.output
    assert ready.etc_ssh() == before


def test_the_check_mode_preview_changes_nothing(ready: Server):
    before = ready.etc_ssh()
    assert ready.fix("--check", "--diff"), ready.output
    assert "+PermitRootLogin no" in ready.output
    assert ready.etc_ssh() == before


def test_settings_from_an_earlier_run_stay(ready: Server):
    """The second audit only reports X11, so its playbook knows nothing about the rest."""
    ready.sh(f"rm {DROP_INS}/00-weak.conf")
    ready.drop_in("00-blindagem.conf", "PermitRootLogin no", "PasswordAuthentication no")
    assert ready.fix(only="ssh.x11_forwarding"), ready.output
    assert ready.effective() == SAFE | {"maxauthtries": "6"}


def test_a_stricter_value_is_not_loosened(ready: Server):
    ready.generate("--only ssh.max_auth_tries")
    ready.sh(f"rm {DROP_INS}/00-weak.conf")
    ready.drop_in("50-site.conf", "MaxAuthTries 2")
    assert ready.apply(), ready.output
    assert ready.effective()["maxauthtries"] == "2"


def test_a_config_without_include_gets_only_our_file(ready: Server):
    ready.sh("sed -i '/^Include/d' /etc/ssh/sshd_config")
    ready.drop_in("50-dormant.conf", "AllowUsers nobody")
    assert ready.fix(), ready.output
    assert ready.effective() == SAFE
    assert "allowusers" not in ready.sh("/usr/sbin/sshd -T")


def test_the_1_0_0_file_is_left_alone_and_mentioned(ready: Server):
    ready.drop_in("10-blindagem.conf", "PermitRootLogin no")
    assert ready.fix(), ready.output
    assert ready.sh(f"cat {DROP_INS}/10-blindagem.conf") == "PermitRootLogin no\n"
    assert "10-blindagem.conf" in ready.output


@pytest.mark.parametrize(
    "line", ["PermitRootLogin no # comment", "PermitRootLogin prohibit-password"]
)
def test_a_1_0_0_setting_keeps_working(ready: Server, line: str):
    ready.sh(f"rm {DROP_INS}/00-weak.conf; echo 'PermitRootLogin yes' >> /etc/ssh/sshd_config")
    ready.drop_in("10-blindagem.conf", line)
    before = ready.effective()["permitrootlogin"]
    assert ready.fix(only="ssh.x11_forwarding"), ready.output
    assert ready.effective()["permitrootlogin"] == before != "yes"


def test_a_lowercase_directive_in_our_file_is_replaced(ready: Server):
    ready.drop_in("00-blindagem.conf", "permitrootlogin yes")
    assert ready.fix(), ready.output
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

    assert not ready.fix()

    assert named in ready.output
    assert ready.etc_ssh() == before


def test_a_directive_above_the_include_is_named_and_nothing_changes(ready: Server):
    ready.sh("sed -i '1i PasswordAuthentication yes' /etc/ssh/sshd_config")
    before = ready.etc_ssh()
    assert not ready.fix()
    assert "/etc/ssh/sshd_config:1:" in ready.output
    assert ready.etc_ssh() == before


def test_a_daemon_that_does_not_restart_is_not_a_success(ready: Server):
    """Stopped by hand and started without a pid file, so the init script cannot stop it."""
    ready.sh("service ssh stop; /usr/sbin/sshd -o PidFile=none; sleep 1")
    before = ready.etc_ssh()
    assert not ready.fix()
    assert "Check that the restart replaced the old daemon" in ready.output
    assert ready.etc_ssh() == before


def test_a_failure_elsewhere_does_not_leave_the_old_daemon_running(ready: Server):
    ready.give_key("root")
    ready.generate()
    failing = "    - name: Fail after SSH\n      ansible.builtin.command: /bin/false\n"
    ready.playbook.write_text(ready.playbook.read_text().rstrip("\n") + "\n\n" + failing)
    assert not ready.apply()
    assert ready.effective() == SAFE
    assert "Permission denied" in ready.login("root")


def test_match_blocks_for_others_are_mentioned(ready: Server):
    ready.drop_in("50-x.conf", "Match User backup", "PasswordAuthentication yes")
    assert ready.fix(), ready.output
    assert "Match User backup" in ready.output


# ------------------------------------------------------------------ what is selected


@pytest.mark.parametrize("option", ["--tags", "--skip-tags"])
def test_choosing_ssh_checks_by_tag_is_refused(ready: Server, option: str):
    before = ready.etc_ssh()
    assert not ready.fix(option, "ssh.password_auth")
    assert "blindagem fix --only" in ready.output
    assert ready.etc_ssh() == before


def test_unrelated_fixes_do_not_need_an_ssh_login(server: Server):
    server.generate("--category ssh,permissions")
    assert server.apply(*THROUGH_DOCKER, "--tags", "permissions"), server.output
    assert server.sh("stat -c %a /etc/shadow").strip() == "640"
    assert server.effective() == WEAK


# ------------------------------------------------------- other ways in for a password


def test_keyboard_interactive_does_not_keep_passwords_alive(ready: Server):
    ready.sh("sed -i '/^KbdInteractive/d' /etc/ssh/sshd_config")
    ready.drop_in("00-weak.conf", "PasswordAuthentication no")
    ready.sh("service ssh restart")
    assert "keyboard-interactive" in ready.login("admin", "-o PubkeyAuthentication=no")
    assert ready.fix(), ready.output
    assert ready.login("admin", "-o PubkeyAuthentication=no").endswith("(publickey).")


def test_keyboard_interactive_as_a_second_factor_is_not_broken(ready: Server):
    """The account Ansible uses is exempt, everybody else needs a key and a code."""
    ready.sh("sed -i '/^KbdInteractive/d' /etc/ssh/sshd_config")
    second_factor = "AuthenticationMethods publickey,keyboard-interactive"
    ready.drop_in("50-2fa.conf", second_factor, "Match User admin", "AuthenticationMethods any")
    before = ready.etc_ssh()
    assert not ready.fix()
    assert "AuthenticationMethods cannot be satisfied" in ready.output
    assert ready.etc_ssh() == before

    assert ready.fix(only="ssh.root_login"), ready.output


def test_a_drop_in_directory_open_to_everyone_is_closed(ready: Server):
    ready.sh(f"chmod 600 /etc/ssh/sshd_config; chmod 777 {DROP_INS}; chmod 666 {DROP_INS}/*")
    assert ready.fix(), ready.output
    assert ready.sh(f"stat -c %a {DROP_INS} {DROP_INS}/00-weak.conf").split() == ["755", "644"]


def test_the_firewall_opens_every_port_sshd_listens_on(ready: Server):
    ready.drop_in("50-port.conf", "Port 2222", "ListenAddress 0.0.0.0:2022")
    ready.sh("apt-get update -qq && apt-get install -qq ufw 2>&1")
    assert ready.fix(only="net.firewall_active"), ready.output
    rules = ready.sh("ufw status")
    assert "Status: active" in rules
    assert "2222/tcp" in rules
    assert "2022/tcp" in rules


# ------------------------------------------------------------------------- lock-out


def assert_refused(server: Server, *args: str, user: str = "admin") -> None:
    before = server.etc_ssh()
    assert not server.fix(*args, user=user)
    assert "You could be locked out" in server.output
    assert "ansible-playbook -i <host>, -u <user>" in server.output
    assert server.etc_ssh() == before


def test_root_is_refused(ready: Server):
    """The other account looks fine, but nothing proves that it can get in. Here it cannot."""
    ready.give_key("root")
    ready.sh(f"echo 'DenyUsers admin' > {DROP_INS}/50-x.conf; service ssh restart")
    assert_refused(ready, user="root")


def test_another_account_with_uid_0_is_refused(ready: Server):
    ready.sh("usermod -o -u 0 admin; chown -R admin /home/admin; service ssh restart")
    assert_refused(ready)


def test_a_login_with_a_password_is_refused(ready: Server):
    ready.add_user("bob")
    password = ("-e", "ansible_password=secret")
    ping = ("ansible", "all", "-i", f"{ready.address},", "-u", "bob", "-m", "ping")
    assert ready.run(*ping, *password), ready.output
    # That connection stays open, and Ansible goes on using it without asking for the password.
    assert ready.run(*ping), ready.output

    assert_refused(ready, user="bob")
    assert_refused(ready, *password, user="bob")


def test_a_connection_that_is_not_ssh_is_refused(ready: Server):
    assert_refused(ready, *THROUGH_DOCKER)


def test_running_on_the_server_itself_is_refused(ready: Server):
    """Even from an SSH session, which may have been opened with a password."""
    ready.sh("pip install -q ansible-core 2>&1")
    ready.generate()
    before = ready.etc_ssh()
    output = ready.sh(
        "cd /tmp; SSH_CONNECTION='192.0.2.1 1 192.0.2.2 22' LOGNAME=admin "
        "runuser -u admin -- ansible-playbook -i localhost, -c local /tmp/fix.yml",
        check=False,
    )
    assert "You could be locked out" in output
    assert ready.etc_ssh() == before


def test_a_user_without_sudo_gets_nowhere(ready: Server):
    ready.sh("rm /etc/sudoers.d/admin")
    before = ready.etc_ssh()
    assert not ready.fix()
    assert "sudo" in ready.output
    assert ready.etc_ssh() == before


def test_the_old_key_file_variable_proves_nothing(ready: Server):
    ready.sh("rm /home/admin/.ssh/authorized_keys")
    ready.give_key("root")
    assert_refused(ready, "-e", "blindagem_authorized_keys=/root/.ssh/authorized_keys", user="root")


def test_files_of_other_users_are_not_read(ready: Server):
    """The first version read every authorized_keys as root, so any user could hang it."""
    for user, trap in (("bob", "mkfifo"), ("eve", "ln -s /dev/zero")):
        ready.add_user(user)
        ready.sh(f"mkdir /home/{user}/.ssh; {trap} /home/{user}/.ssh/authorized_keys")
    assert ready.fix(), ready.output


def test_a_home_directory_from_the_user_database_is_never_run(ready: Server):
    """LDAP and NSS hand over whatever is in the field, and this runs as root."""
    ready.sh("echo 'eve:x:1500:1500::/x,g;1e touch /root/pwned:/bin/sh' >> /etc/passwd")
    ready.drop_in("50-x.conf", "AuthorizedKeysFile %h/.ssh/authorized_keys")
    ready.fix()
    assert "pwned" not in ready.sh("ls /root")


def test_console_access_can_be_declared(server: Server):
    assert server.fix(*THROUGH_DOCKER, "-e", "blindagem_allow_lockout=true"), server.output
    assert server.effective() == SAFE


def test_a_server_that_stops_answering_gets_its_configuration_back(ready: Server):
    """The port was only in the command line of this daemon, so the restart loses it."""
    ready.sh("service ssh stop; /usr/sbin/sshd -p 2222; sleep 1")
    before = ready.etc_ssh()
    assert not ready.fix("-e", "ansible_port=2222")
    assert "Log in through the new daemon" in ready.output
    assert ready.etc_ssh() == before
