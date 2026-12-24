#!/usr/bin/env bash
# End to end, in the two steps a real administrator takes:
#   1. apply the generated playbook   -> the automated findings go away
#   2. do the manual step it listed   -> the critical finding goes away and the score moves
set -euo pipefail
workdir=$(mktemp -d)
trap 'rm -r "$workdir"; docker rm -f blindagem-e2e >/dev/null 2>&1 || true' EXIT
# Addresses are reused, connections to an earlier container must not be.
export ANSIBLE_SSH_CONTROL_PATH_DIR="$workdir/cp"

docker run -d --name blindagem-e2e blindagem-weak
# The image ships without apt lists, so updates.pending can only answer "unknown".
# The playbook refreshes them, and packages that were outdated all along would then
# show up as a new failure. Refresh first so both audits know the same things.
docker exec blindagem-e2e apt-get update -qq
# The playbook turns off password and root logins, so it only runs over SSH, as a regular user
# who gets in with a key and has sudo.
ssh-keygen -q -t ed25519 -N '' -f "$workdir/key"
docker cp "$workdir/key.pub" blindagem-e2e:/tmp/key.pub
docker exec blindagem-e2e sh -c "useradd -m -s /bin/sh admin \
  && echo 'admin ALL=(ALL) NOPASSWD: ALL' > /etc/sudoers.d/admin \
  && install -d -m 700 -o admin -g admin /home/admin/.ssh \
  && install -m 600 -o admin -g admin /tmp/key.pub /home/admin/.ssh/authorized_keys \
  && service ssh start"
address=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' blindagem-e2e)
docker exec blindagem-e2e blindagem audit --json --profile container > before.json
docker exec blindagem-e2e blindagem fix --profile container -o /tmp/fix.yml
docker cp blindagem-e2e:/tmp/fix.yml fix.yml
# Back to an empty cache: the playbook has to cope with that on its own.
docker exec blindagem-e2e sh -c 'rm -rf /var/lib/apt/lists/*'

ansible-lint fix.yml

# kernel and net are skipped: /proc/sys is read-only inside a container.
# The container is new every time, so its host key stays out of known_hosts.
ansible-playbook -i "$address," -u admin --private-key "$workdir/key" fix.yml \
  --skip-tags kernel,net \
  --ssh-common-args '-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null'

docker exec blindagem-e2e blindagem audit --json --profile container > after.json
echo "== after the playbook =="
python3 tests/e2e/assert_improved.py before.json after.json \
  --expect-fixed ssh.root_login,ssh.password_auth,ssh.max_auth_tries,ssh.x11_forwarding

# The playbook deliberately refuses to delete accounts, so the report lists it as
# manual work. Doing it here proves the report's manual steps are the real remainder.
echo "== after the manual step the report asked for =="
docker exec blindagem-e2e sed -i '/^toor:/d' /etc/passwd
docker exec blindagem-e2e blindagem audit --json --profile container > after-manual.json
python3 tests/e2e/assert_improved.py before.json after-manual.json --expect-higher-score
