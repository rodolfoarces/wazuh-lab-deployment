# wazuh-lab-deployment

`wazuh-lab` deploys Wazuh 5.x and 4.x lab environments on local virtual machines. Vagrant creates the machines, on
KVM/libvirt, VirtualBox or VMware Workstation, and [wazuh-ansible](https://github.com/wazuh/wazuh-ansible) installs
Wazuh on them. Ansible runs inside the lab, so this host does not need it.

> [!WARNING]
> These labs are for educational and testing purposes only. They are not production-ready deployments: do not use
> them to protect real systems or to hold real data. For production, follow the
> [Wazuh documentation](https://documentation.wazuh.com/).

The default topology is `aio`. Use `distributed` when a lab needs the manager on its own machine.

| Topology | Machines | Default size |
|---|---|---|
| `aio` | `wazuh`: indexer, manager and dashboard | 2 CPUs, 8 GB |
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

VirtualBox is slower when Hyper-V is active, which WSL 2, Docker Desktop and some security features of Windows turn
on. It also has [a bug](https://github.com/VirtualBox/virtualbox/issues/1003) then that freezes the machines for
minutes, so they get a spare virtual CPU, which Linux does not see, to work around it. They can still be unstable: in
the tests, one crashed after 17 minutes. If a lab stops answering, power its machine off in VirtualBox, and run `start`
again.

Windows support is new: only an `aio` lab of 5.0 has been deployed from a Windows host.

### VMware Workstation

[VMware Workstation](https://www.vmware.com/products/desktop-hypervisor/workstation-and-fusion) can replace VirtualBox,
or KVM and libvirt. It also needs the Vagrant VMware Utility and the `vagrant-vmware-desktop` plugin: see
[their installation](https://developer.hashicorp.com/vagrant/docs/providers/vmware/installation). Labs use it when
neither libvirt nor VirtualBox is installed, or with `up NAME --provider vmware_desktop`.

> [!NOTE]
> VMware support is experimental: only `aio` labs of 5.0, one of them with `--agent`, and a distributed lab of 4.14 have been
> deployed, from Windows with Workstation 26. `--expose` and VMware on Linux have not been tried.

- On Windows, the utility may not find Workstation 26, and its installer then refuses to run. See
  [this issue](https://github.com/hashicorp/vagrant-vmware-desktop/issues/177).
- With Workstation 26, Vagrant could not create the network of a lab. Use one that VMware already has, such as its
  VMnet1: `ipconfig` shows its address, and `--subnet` takes its subnet, such as `--subnet 192.168.105.0/24`. Each lab
  needs its own.
- The machines use the box `bento/ubuntu-24.04`, because the one of the other providers has no version for VMware.
  It leaves half of its 64 GB disk unassigned, so the first start adds that to the system's filesystem: a 4.x manager
  uses almost 30 GB while it prepares its vulnerability database.
- VMware keeps the network of a deleted lab, and the next lab uses it again. The Virtual Network Editor of VMware
  removes it.
- With `--expose`, a distributed lab does not publish the indexer API: VMware cannot forward to the only address where
  that indexer listens.

## Use

```bash
./wazuh-lab up demo
```

This creates the all-in-one lab `demo`, installs Wazuh, and checks that every component answers. If it stops partway,
run the same command to resume it.

A start that failed can leave machines half made. On libvirt, `up` removes them before it tries again. On
VirtualBox, when the machines do not start, `up` and `start` print what they found left behind and the `VBoxManage`
commands that remove it.

`--log FILE` also writes what `up` or `start` print to a file, with the output of Vagrant and Ansible and the error
that ended the command, if any. It adds to the file, so one file keeps every attempt of a deployment:

```bash
./wazuh-lab up demo --log demo.log
```

With `--log`, Ansible prints without colors.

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

### Scenarios

A scenario prepares a lab for a use case, such as file integrity monitoring: after deploying Wazuh, `up` configures
it, generates the events of the use case, and verifies that Wazuh detects them. The scenarios are in
[wazuh-lab-scenario](https://github.com/rodolfoarces/wazuh-lab-scenario): use cases of the Proof of Concept guide, of
the Wazuh blog, and custom ones. It also explains how to write one. With a clone of it next to this repository:

```bash
./wazuh-lab up demo6 --scenario ../wazuh-lab-scenario/poc/fim
```

The scenario chooses the Wazuh version, 5.x or 4.x, and the topology, unless you do, and adds the agent if it needs one.

Any lab that is running can also generate the events of a scenario, whatever it was created with. Name the scenario to
send its events, and then to check their findings:

```bash
./wazuh-lab simulate web-attacks
```

```bash
./wazuh-lab verify web-attacks
```

- `simulate` runs on every running lab, and `verify` on those that have the scenario. `--lab demo6` chooses one.
- The first time that a lab simulates a scenario, `simulate` configures it, which changes its Wazuh and its machines. It
  skips the labs that do not suit the scenario: those of another version or topology, or without the agent it needs.
- The name is that of a folder in a clone of wazuh-lab-scenario next to this repository, or in `$WAZUH_LAB_SCENARIOS`.
  Its start is enough if no other scenario has it, and `poc/fim` tells apart two with the same name. The folder of a
  scenario works too.
- The playbooks of a scenario run inside the lab, as root and with the lab's passwords: use scenarios that you trust.
- The lab keeps a copy of each scenario, so later changes to the original do not reach it.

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

### Reaching a lab from other computers

A lab is reachable only from this host. `--expose` creates a lab that other computers can reach too, through ports
of this host:

```bash
./wazuh-lab up demo5 --expose
```

| Port of this host | Leads to |
|---|---|
| 8443 | The dashboard: `https://THIS-HOST:8443` |
| 55000 | The manager API |
| 9200 | The indexer API (not in a distributed lab on VMware) |
| 1514 and 1515 | The manager ports for agents |
| 1517 | In a 5.x lab, one more manager port for agents |

When a port is taken, by another lab or by another program, the lab gets the next free one. `up` prints the ports
it chose, `status` checks that they are open, and they are in the lab's `lab.json`.

- This host's firewall must allow the ports. `wazuh-lab` does not change it.
- Anyone who can reach this host can then reach the lab, which is not hardened for that: use it on a network you
  trust.
- The ports are open while the lab runs. If `status` reports one as closed, stop and start the lab.
- The certificates name this host's address as it was when the lab was deployed (see
  [Certificates](#certificates)).
- An agent on another computer uses this host's address as the address of the manager. A 5.x agent enrolls with
  a token, which the manager creates for an address that its certificates name. In the manager's machine:

  ```bash
  sudo /var/wazuh-manager/bin/wazuh-manager-authd --create-enrollment-token --address ADDRESS-OF-THIS-HOST \
      --ttl 1d --max-uses 1 --description "an agent outside the lab"
  ```

  The token carries the address and not the ports, so this needs the agent ports at their own numbers on this
  host. When one of them was taken and the lab got another, agents on other computers cannot use it.
- A lab that already exists cannot be exposed: create another one with `--expose`.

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
| `simulate SCENARIO` | Generates the events of a scenario on the running labs, or on one with `--lab NAME` |
| `verify SCENARIO` | Checks that the findings of its last simulation arrived. Also takes `--lab NAME` |
| `ssh NAME [MACHINE]` | Opens a shell on a machine (default: the first one) |
| `cache` | Lists the cached packages, or deletes them with `--clear` |
| `stop NAME` | Shuts the machines down, keeping everything in them |
| `start NAME` | Starts a stopped lab as it was, and checks Wazuh |
| `destroy NAME` | Deletes the machines, their disks and the passwords |

Options of `up` for a new lab:

- `--agent` adds a machine with a Wazuh agent (see [Linux agent](#linux-agent)).
- `--scenario FOLDER` prepares the lab for a use case (see [Scenarios](#scenarios)).
- `--expose` lets other computers reach the lab (see
  [Reaching a lab from other computers](#reaching-a-lab-from-other-computers)).
- `--memory 6144` sets the memory of every machine, and `--memory manager=2048` that of one.
- `--subnet 10.80.0.0/24` replaces the subnet chosen for the lab: a free `10.77.x.0/24`, or on VirtualBox
  one from `192.168.56.0/24` to `192.168.63.0/24`. VirtualBox on Linux allows no others by default.
- `--provider` selects what runs the machines: `libvirt`, `virtualbox` or `vmware_desktop`.
- `--ref BRANCH` uses a wazuh-ansible branch or tag instead of a released version.
- `--box NAME` selects another Vagrant box. It needs a version for the provider.

`up` and `start` refuse to run when the host does not have enough free memory. `--force` skips that check.
`--log FILE` saves their output.

The labs are reachable only from this host, unless they were created with `--expose`. The browser warns about the
dashboard certificate because the lab's own CA signs it.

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
5. In a lab with a scenario, Ansible stays on that machine. Each playbook of the scenario is copied there with the
   keys and the passwords, which are removed when it ends.

Labs run the playbooks of wazuh-ansible as they are:

| | `aio` | `distributed` |
|---|---|---|
| 5.x | `wazuh-aio.yml` | `wazuh-distributed.yml` |
| 4.x | `wazuh-single.yml` | `wazuh-indexer.yml`, `wazuh-manager-oss.yml` and `wazuh-dashboard.yml` |

After them, an all-in-one lab runs [playbooks/wazuh-aio-indexer.yml](playbooks/wazuh-aio-indexer.yml). The
playbooks of wazuh-ansible make the indexer listen only on the machine's address in the lab; this makes it listen
on every address of the machine, so that it also answers at `127.0.0.1` inside it.

The agent of a 5.x lab comes from `wazuh-agent.yml`, which creates an enrollment token on the manager. The agent
playbook of 4.x is an example to fill in, so a 4.x lab applies its role with
[playbooks/wazuh-4-agent.yml](playbooks/wazuh-4-agent.yml), and the agent enrolls by itself.

The 5.x playbooks generate their own passwords. The 4.x ones use well-known defaults, so for 4.x this tool:

- gives them the addresses and random indexer and dashboard passwords as variables
  ([playbooks/wazuh-4-vars.yml](playbooks/wazuh-4-vars.yml));
- creates the certificates before them, for every address of each machine
  ([playbooks/wazuh-4-certificates.yml](playbooks/wazuh-4-certificates.yml); see [Certificates](#certificates));
- then changes the passwords of the Wazuh server API, which they have no variable for
  ([playbooks/wazuh-4-passwords.yml](playbooks/wazuh-4-passwords.yml)).

### Certificates

The playbooks of wazuh-ansible issue certificates for the address of each machine in the lab. A lab adds the other
addresses that reach the machine: `127.0.0.1`, the machine's other addresses, such as the one Vagrant manages it
through, and, in a lab created with `--expose`, the address of this host.

| | Certificates with those addresses | Playbook |
|---|---|---|
| 5.x | The manager ones: agent listener and API | [wazuh-5-addresses.yml](playbooks/wazuh-5-addresses.yml) |
| 4.x | The indexer, dashboard and manager ones | [wazuh-4-certificates.yml](playbooks/wazuh-4-certificates.yml) |

In 5.x, enrollment tokens depend on the certificate of the agent listener, and the playbook sets the variables that
wazuh-ansible has for its names. In 4.x, the certificate tool allows one address for each certificate, so the
playbook issues them again with the same keys and CA.

The address of this host is read when the lab is deployed. If it changes, `up NAME --redeploy` issues the 4.x
certificates again. A 5.x lab keeps the certificates it was deployed with, so it needs a new lab.

## Tests

```bash
python3 -m unittest discover tests
```
