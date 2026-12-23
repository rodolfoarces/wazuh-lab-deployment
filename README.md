# wazuh-lab-deployment

`wazuh-lab` deploys Wazuh 5.x lab environments on local virtual machines. Vagrant creates the machines on
KVM/libvirt, and the [wazuh-ansible](https://github.com/wazuh/wazuh-ansible) playbooks install Wazuh on them.

| Topology | Machines | Default size |
|---|---|---|
| `aio` | `wazuh`: indexer, manager and dashboard | 4 CPUs, 8 GB |
| `distributed` | `manager`: manager | 2 CPUs, 4 GB |
| | `indexer-dashboard`: indexer and dashboard | 4 CPUs, 8 GB |

The machines run Ubuntu 24.04.

## Requirements

A Linux host with KVM, and:

- libvirt, with your user in the `kvm` and `libvirt` groups
- [Vagrant](https://developer.hashicorp.com/vagrant/install) with the `vagrant-libvirt` plugin
- Ansible with the `community.general` collection (the `ansible` package has both)
- Python 3.10 or later, Git, OpenSSL and an SSH client

On Ubuntu, once Vagrant is installed from HashiCorp's repository:

```bash
sudo apt install libvirt-daemon-system libvirt-dev ruby-dev build-essential ansible git
```

```bash
vagrant plugin install vagrant-libvirt
```

`./wazuh-lab doctor` checks all of this, and says how to fix what is missing.

## Use

```bash
./wazuh-lab up demo --topology distributed
```

This creates the lab `demo`, installs Wazuh, and checks that every component answers. If it stops partway,
run `./wazuh-lab up demo` to resume it.

| Command | What it does |
|---|---|
| `list` | Lists the labs |
| `status NAME` | Shows the machines, and checks the indexer, the manager API and the dashboard |
| `credentials NAME` | Prints the passwords |
| `ssh NAME [MACHINE]` | Opens a shell on a machine (default: the first one) |
| `stop NAME` / `start NAME` | Shuts the machines down, or starts them again |
| `destroy NAME` | Deletes the machines, their disks and the passwords |

Options of `up` for a new lab:

- `--memory 6144` sets the memory of every machine, and `--memory manager=2048` that of one.
- `--subnet 10.80.0.0/24` replaces the subnet chosen for the lab, a free `10.77.x.0/24`.
- `--ref v5.0.0` selects the wazuh-ansible tag or branch, which sets the Wazuh version. Only 5.x works.
- `--box NAME` selects another Vagrant box. It needs a libvirt version.

`up` and `start` refuse to run when the host does not have enough free memory. `--force` skips that check.

The labs are reachable only from this host. The browser warns about the dashboard certificate because the
lab's own CA signs it.

## Where things are

Each lab has a folder in `~/.local/share/wazuh-lab/labs/` (set `WAZUH_LAB_HOME` to move it), with its
`Vagrantfile`, its own copy of wazuh-ansible, and its passwords and CA. Do not delete that folder by hand:
use `destroy`, which also removes the machines.

The copy of wazuh-ansible comes from a clone next to this repository when it has the requested tag, and
from GitHub otherwise. Set `WAZUH_ANSIBLE_REPO` to a path or URL to use another one.

## Tests

```bash
python3 -m unittest discover tests
```
