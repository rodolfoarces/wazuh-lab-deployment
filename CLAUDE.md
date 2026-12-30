# wazuh-lab-deployment

`wazuh-lab` deploys Wazuh 5.x and 4.x labs on local virtual machines, for education and testing, never for
production. Vagrant creates the machines on libvirt, VirtualBox or VMware Workstation, and wazuh-ansible installs Wazuh
from inside the lab. [README.md](README.md) is the user documentation: read it for the commands, options and how a
deployment works.

## Layout

| Path | What it is |
|---|---|
| `wazuh-lab` | The whole tool: one Python script, standard library only, Python 3.12 or later |
| `wazuh-lab.cmd` | Windows launcher for the script |
| `templates/Vagrantfile` | Copied into each lab. It reads the machines from the lab's `lab.json` |
| `playbooks/setup.sh` | Installs Ansible in a virtual environment on the lab machine that runs the playbooks |
| `playbooks/wazuh-4-*.yml` | Variables, certificates, password changes and the agent playbook that only 4.x labs need |
| `playbooks/wazuh-5-addresses.yml` | Runs first in 5.x labs: the addresses that the manager certificates name |
| `playbooks/wazuh-aio-indexer.yml` | Runs last in all-in-one labs: the indexer listens on every address |
| `tests/test_wazuh_lab.py` | Unit tests. They load the script as a module and need no virtual machine |

Labs live outside the repository, in `~/.local/share/wazuh-lab/` (or `$WAZUH_LAB_HOME`): `labs/NAME/` holds
`lab.json`, the `Vagrantfile`, a copy of wazuh-ansible, the passwords and the CA; `cache/` holds the Wazuh packages.

The scenarios of `up --scenario FOLDER` and `simulate SCENARIO` are in another repository, `wazuh-lab-scenario`, whose
README describes their format. `read_scenario` checks it, and `scenario_inventory` makes the groups and variables that
their playbooks get: change them together with that README.

## Diagnosing the host

Start with the tool's own check. It names what is missing and where to get it:

```bash
./wazuh-lab doctor                        # --provider virtualbox or vmware_desktop checks that one instead
```

When a check fails and the hint is not enough, look at what it tests (`doctor_checks` in `wazuh-lab`):

```bash
ls -l /dev/kvm; id -nG                    # KVM: the device, and the kvm and libvirt groups
virsh -c qemu:///system list --all        # libvirt: must connect without sudo
systemctl status virtqemud.socket libvirtd.socket
vagrant --version; vagrant plugin list    # Vagrant, and the vagrant-libvirt plugin
free -m                                   # up and start refuse to run without enough free memory
```

To configure a host, follow the references in the README's Requirements section rather than improvising steps.
Installing packages needs `sudo`, so give the user the commands instead of running them. The plugin must be
installed as the user, not with `sudo`.

## Diagnosing a lab

```bash
./wazuh-lab list                          # the labs, and whether they run
./wazuh-lab status NAME                   # the machines, and the indexer, manager API and dashboard checks
./wazuh-lab ssh NAME [MACHINE]            # a shell on a machine
./wazuh-lab credentials NAME              # prints passwords: do not paste them into commits, issues or chats
```

Inside a machine, the services are `wazuh-indexer`, `wazuh-manager` and `wazuh-dashboard`, and `wazuh-agent` on
the machine `agent` of a lab created with `--agent`:

```bash
systemctl status wazuh-indexer wazuh-manager wazuh-dashboard
sudo journalctl -u wazuh-indexer --no-pager -n 100
```

For what Vagrant and the provider see, use the lab's folder. The libvirt domains are named
`wazuh-lab-NAME-MACHINE` and the network `wazuh-lab-NAME`:

```bash
VAGRANT_CWD=~/.local/share/wazuh-lab/labs/NAME vagrant status
VAGRANT_CWD=~/.local/share/wazuh-lab/labs/NAME VAGRANT_LOG=info vagrant up   # verbose Vagrant
virsh -c qemu:///system list --all; virsh -c qemu:///system net-list --all
cat ~/.local/share/wazuh-lab/labs/NAME/lab.json
```

A lab created with `--expose` has its ports in `forwarded_ports` of `lab.json`. On libvirt each one is an `ssh -L`
process that Vagrant starts with the machine, with its log in the lab's `.vagrant/machines/MACHINE/libvirt/logs/`; on
VirtualBox it is a NAT rule of the machine. `ss -ltn` shows what listens on this host.

When the machines do not start on VirtualBox, the error ends with what `cleanup_hints` found. The same by hand:
`VBoxManage list vms`, `list hdds` and `list hostonlyifs` show what exists, and the machines are named
`wazuh-lab-NAME-MACHINE` there too.

On VMware (`vmware_desktop`), `vmrun list` shows the VMX files of the running machines, which are in the lab's
`.vagrant/machines/MACHINE/vmware_desktop/`. The plugin works through the service `vagrant-vmware-utility`
(`VagrantVMware` on Windows), on port 9922, with its log in `C:\ProgramData\HashiCorp\vagrant-vmware-desktop\logs` on
Windows. It could not create networks with Workstation 26: see the README. Only `aio` labs of 5.0, also with `--agent`, and a
distributed lab of 4.14 have been deployed.

`up` and `start` keep no log unless they run with `--log FILE`. Ask for it when a deployment has to be diagnosed
afterwards.

A deployment that fails leaves Ansible and the playbooks on the controller machine, in `/home/vagrant/wazuh-lab`,
and `./wazuh-lab up NAME` resumes it. Read the Ansible output before retrying: the failing task is usually the answer.

A lab created with `--scenario` keeps its copy in `labs/NAME/scenario`, and those that `simulate SCENARIO` added are in
`labs/NAME/scenarios/`. In `lab.json` they are `scenario` and `added_scenarios`, and `configured` tells whether
`configure.yml` finished: `simulate` runs it again if not, and `up NAME` does for the first one. `simulate SCENARIO` and
`verify SCENARIO` run the other two playbooks, on every running lab or on that of `--lab NAME`.

Ask before running anything slow or destructive:

- `up` needs 8 GB of free memory, about 10 minutes and 1 to 2 GB of downloads.
- `destroy` and `cache --clear` delete data. Never delete a lab's folder by hand: `destroy` also removes the machines.
- `simulate SCENARIO` configures every running lab that suits the scenario: use `--lab NAME` for only one.
- `up NAME --redeploy` can undo changes made to the Wazuh configuration.

## Improving the tool

Run the tests after every change to `wazuh-lab`. They take under a second:

```bash
python3 -m unittest discover tests
```

- Keep `wazuh-lab` a single script with no dependencies outside the standard library. It must keep working on Linux
  and Windows, and with every provider: check `WINDOWS` and `lab["provider"]` paths when touching shared code.
- Report problems to the user with `LabError`, which prints without a traceback.
- Put logic in functions that take and return plain values, and test them in `tests/test_wazuh_lab.py`. What needs
  Vagrant or SSH cannot be unit-tested: say so when a change was not tried on a real lab.
- A lab keeps the settings it was created with in `lab.json`. A change to that format must still read existing labs.
- The labs run the wazuh-ansible playbooks as they are. Fix a playbook problem with variables or a small playbook of
  our own in `playbooks/`, not with a patched copy.
- Files that the machines read use LF line endings also on Windows (`.gitattributes`).

Documentation:

- Link to the upstream documentation instead of repeating it. Installation steps for Vagrant, VirtualBox, libvirt or
  the plugin belong to their projects: the README and the hints of `doctor` point there.
- Keep hints and instructions free of one distribution's package names.
- When a command, option or behavior changes, update the README in the same commit.

Git: work goes to the `dev` branch, and reaches `main` through a pull request. Commit and push only when asked.
