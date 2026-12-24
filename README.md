# wazuh-lab-deployment

`wazuh-lab` deploys Wazuh 5.x and 4.x lab environments on local virtual machines. Vagrant creates the machines, on
KVM/libvirt or VirtualBox, and [wazuh-ansible](https://github.com/wazuh/wazuh-ansible) installs Wazuh on them.
Ansible runs inside the lab, so this host does not need it.

> [!WARNING]
> These labs are for educational and testing purposes only. They are not production-ready deployments: do not use
> them to protect real systems or to hold real data. For production, follow the
> [Wazuh documentation](https://documentation.wazuh.com/).

The default topology is `aio`. Use `distributed` when a lab needs the manager on its own machine.

| Topology | Machines | Default size |
|---|---|---|
| `aio` | `wazuh`: indexer, manager and dashboard | 4 CPUs, 8 GB |
| `distributed` | `manager`: manager | 2 CPUs, 4 GB |
| | `indexer-dashboard`: indexer and dashboard | 4 CPUs, 8 GB |

With `--agent`, either topology gets one more machine, `agent`, with a Wazuh agent enrolled in the lab's manager
(1 CPU, 1 GB).

The machines run Ubuntu 24.04.

## Quickstart

This deploys Wazuh 5.0 on one virtual machine. It needs 8 GB of free memory, and takes about 10 minutes plus the
downloads. On Windows, run `.\wazuh-lab.cmd` instead of `./wazuh-lab`.

1. Clone this repository. It is private, so you need access to it and an SSH key in your GitHub account:

   ```bash
   git clone git@github.com:rodolfoarces/wazuh-lab-deployment.git
   ```

   ```bash
   cd wazuh-lab-deployment
   ```

2. Check this host. If something is missing, this says how to install it (see also [Requirements](#requirements)):

   ```bash
   ./wazuh-lab doctor
   ```

3. Create the lab `demo`:

   ```bash
   ./wazuh-lab up demo --wazuh 5.0
   ```

4. The last lines show the address of the dashboard. Open it in a browser of this host, accept the warning about the
   certificate, and sign in as `admin` with the password that this prints:

   ```bash
   ./wazuh-lab credentials demo
   ```

When you finish, `./wazuh-lab stop demo` shuts the lab down and keeps it for later, and `./wazuh-lab destroy demo`
deletes it.

## Requirements

`wazuh-lab doctor` checks what is needed, and says how to fix what is missing. Every host needs Internet access.

### Linux

- KVM and libvirt, with your user in the `kvm` and `libvirt` groups
- [Vagrant](https://developer.hashicorp.com/vagrant/install), installed from HashiCorp's repository
- The [`vagrant-libvirt`](https://vagrant-libvirt.github.io/vagrant-libvirt/installation.html) plugin
- Python 3.12 or later, and an SSH client

[VirtualBox](https://www.virtualbox.org/wiki/Linux_Downloads) can replace KVM, libvirt and the plugin. Labs use it
when libvirt is not installed, or with `up NAME --provider virtualbox`. It cannot run machines while KVM is
running others.

### Windows

- [VirtualBox](https://www.virtualbox.org/wiki/Downloads)
- [Vagrant](https://developer.hashicorp.com/vagrant/install)
- [Python](https://www.python.org/downloads/windows/) 3.12 or later, with the `py` command
- The OpenSSH client, an optional feature that Windows 10 and 11 normally have installed

Run `.\wazuh-lab.cmd` where this document says `./wazuh-lab`:

```powershell
.\wazuh-lab.cmd up demo
```

VirtualBox is slower when Hyper-V is active, which WSL 2, Docker Desktop and some security features of Windows turn on.

Windows support is new: its unit tests passed on Windows, but no lab has been deployed from a Windows host yet.

## Use

```bash
./wazuh-lab up demo
```

This creates the all-in-one lab `demo`, installs Wazuh, and checks that every component answers. If it stops partway,
run the same command to resume it.

A lab name has up to 30 lower case letters, digits and hyphens, and does not start or end with a hyphen: `demo` and
`wazuh-5-test` are valid, `My Lab` is not.

For two machines:

```bash
./wazuh-lab up demo2 --topology distributed
```

### Linux agent

`--agent` adds the machine `agent` to a new lab, installs the Wazuh agent on it and enrolls it in the lab's manager:

```bash
./wazuh-lab up demo3 --topology distributed --agent
```

It works with both topologies and with 4.x and 5.x. `status` then also checks that the agent runs and is enrolled.
A lab that already exists cannot get an agent: create another lab with `--agent`.

### Connecting to the machines

`ssh` opens a shell on a machine of the lab, as the user `vagrant`, who can use `sudo` without a password. An
all-in-one lab has one machine, so its name is enough:

```bash
./wazuh-lab ssh demo
```

A distributed lab has a machine for each role, so name the one you want. The indexer shares its machine with the
dashboard:

| To reach | Command |
|---|---|
| The manager | `./wazuh-lab ssh demo3 manager` |
| The indexer and the dashboard | `./wazuh-lab ssh demo3 indexer-dashboard` |
| The agent, in a lab created with `--agent` | `./wazuh-lab ssh demo3 agent` |

Without a machine name, `ssh` opens the first one: `manager` in a distributed lab. In an all-in-one lab with an agent,
the machines are `wazuh` and `agent`. `./wazuh-lab status demo3` lists the machines of a lab and their addresses.

### Wazuh version

Labs run Wazuh 5.0.0 unless you choose another version with `--wazuh`:

```bash
./wazuh-lab up demo4 --wazuh 4
```

| Value | Version |
|---|---|
| `4` | The latest 4.x release |
| `4.14` | The latest 4.14 release |
| `4.14.12` | Exactly that one |

The same works for 5.x. A lab keeps the version it was created with. 4.x labs were tested with 4.14.12; much
older releases may not work with a current Ansible.

### Package cache

The first lab of each version downloads the Wazuh packages (1 to 2 GB) for this host's architecture to the `cache`
folder (see [Where things are](#where-things-are)). Later labs copy them from there. Every machine still verifies the
packages before it installs them. The cache saves the download, not much time when the connection is fast: installing
the packages takes longer than downloading them.

- `./wazuh-lab up demo --no-cache` lets the machines download the packages themselves, without reading or
  filling the cache.
- `./wazuh-lab cache` lists the cached packages, and `./wazuh-lab cache --clear` deletes them.

The cache only holds `.deb` packages, for boxes based on Debian or Ubuntu. Other downloads, such as the
playbooks and the Ubuntu packages, still need Internet access.

### Stopping a lab and coming back to it

```bash
./wazuh-lab stop demo
```

```bash
./wazuh-lab start demo
```

A stopped lab uses no memory or CPU, only disk space. It keeps its disks, address and passwords for as long as you
want, so everything you changed inside its machines is there when you start it again.

`up` on a lab that is already deployed only starts it too. `up demo --redeploy` runs the playbooks again, which can
undo changes made to the Wazuh configuration.

### Commands

| Command | What it does |
|---|---|
| `list` | Lists the labs, and whether they are running or stopped |
| `status NAME` | Shows the machines, and checks the indexer, the manager API and the dashboard |
| `credentials NAME` | Prints the passwords |
| `ssh NAME [MACHINE]` | Opens a shell on a machine (default: the first one) |
| `cache` | Lists the cached packages, or deletes them with `--clear` |
| `stop NAME` | Shuts the machines down, keeping everything in them |
| `start NAME` | Starts a stopped lab as it was, and checks Wazuh |
| `destroy NAME` | Deletes the machines, their disks and the passwords |

Options of `up` for a new lab:

- `--agent` adds a machine with a Wazuh agent (see [Linux agent](#linux-agent)).
- `--memory 6144` sets the memory of every machine, and `--memory manager=2048` that of one.
- `--subnet 10.80.0.0/24` replaces the subnet chosen for the lab: a free `10.77.x.0/24`, or on VirtualBox
  one from `192.168.56.0/24` to `192.168.63.0/24`. VirtualBox on Linux allows no others by default.
- `--provider virtualbox` or `--provider libvirt` selects what runs the machines.
- `--ref BRANCH` uses a wazuh-ansible branch or tag instead of a released version.
- `--box NAME` selects another Vagrant box. It needs a version for the provider.

`up` and `start` refuse to run when the host does not have enough free memory. `--force` skips that check.

The labs are reachable only from this host. The browser warns about the dashboard certificate because the
lab's own CA signs it.

## Where things are

Everything is in `~/.local/share/wazuh-lab/`, or `%LOCALAPPDATA%\wazuh-lab\` on Windows. Set `WAZUH_LAB_HOME` to move
it. The package cache is in `cache`, and each lab has a folder in `labs`, with its `Vagrantfile`, its own copy of
wazuh-ansible, and its passwords and CA. Do not delete that folder by hand: use `destroy`, which also removes the
machines.

## How a deployment works

1. `up` downloads wazuh-ansible from GitHub, at the tag of the lab's Wazuh version, and the Wazuh packages.
2. Vagrant creates the machines.
3. The machine with the manager gets Ansible in a Python virtual environment, and runs the playbooks from there.
   In a distributed lab it reaches the other machine over SSH.
4. The passwords and the CA are copied to the lab's folder on this host. Ansible, the playbooks and the keys are
   then removed from the machine. If the deployment fails they stay, and running `up` again resumes it.

Labs run the playbooks of wazuh-ansible as they are:

| | `aio` | `distributed` |
|---|---|---|
| 5.x | `wazuh-aio.yml` | `wazuh-distributed.yml` |
| 4.x | `wazuh-single.yml` | `wazuh-indexer.yml`, `wazuh-manager-oss.yml` and `wazuh-dashboard.yml` |

The agent of a 5.x lab comes from `wazuh-agent.yml`, which creates an enrollment token on the manager. The agent
playbook of 4.x is an example to fill in, so a 4.x lab applies its role with
[playbooks/wazuh-4-agent.yml](playbooks/wazuh-4-agent.yml), and the agent enrolls by itself.

The 5.x playbooks generate their own passwords. The 4.x ones use well-known defaults, so for 4.x this tool:

- gives them the addresses and random indexer and dashboard passwords as variables
  ([playbooks/wazuh-4-vars.yml](playbooks/wazuh-4-vars.yml));
- then changes the passwords of the Wazuh server API, which they have no variable for
  ([playbooks/wazuh-4-passwords.yml](playbooks/wazuh-4-passwords.yml)).

## Tests

```bash
python3 -m unittest discover tests
```
