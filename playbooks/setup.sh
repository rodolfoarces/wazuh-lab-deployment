#!/bin/bash
# Installs Ansible in a virtual environment, on the lab machine that runs the playbooks.
# Usage: setup.sh FOLDER
set -euo pipefail
cd "$1"
export LC_ALL=C.UTF-8 PIP_DISABLE_PIP_VERSION_CHECK=1

if ! python3 -c 'import ensurepip' 2>/dev/null && command -v apt-get >/dev/null; then
    export DEBIAN_FRONTEND=noninteractive
    # A machine that has just booted can still be running its own updates.
    sudo -E apt-get -o DPkg::Lock::Timeout=300 update -qq
    sudo -E apt-get -o DPkg::Lock::Timeout=300 install -y -qq python3-venv >/dev/null
fi

if [ ! -e venv/ready ]; then
    rm -rf venv
    python3 -m venv venv
    venv/bin/pip install --quiet --no-cache-dir 'ansible-core>=2.16,<2.21'
    # The collections that the 5.x playbooks name. They need the Windows one also for Linux hosts.
    install="venv/bin/ansible-galaxy collection install -p venv/collections"
    if ! $install 'community.general:>=10.0.0,<13.0.0' 'ansible.windows:>=2.0.0,<4.0.0' >/dev/null; then
        # Ansible Galaxy can be down for days. These are the repositories that it publishes them from.
        echo "Ansible Galaxy did not answer, so the collections come from GitHub"
        source=git+https://github.com/ansible-collections
        $install "$source/community.general.git,12.6.8" "$source/ansible.windows.git,3.10.0" >/dev/null
    fi
    touch venv/ready
fi
venv/bin/ansible --version | head -1
