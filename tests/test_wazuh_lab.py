import hashlib
import importlib.util
import io
import ipaddress
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
from importlib.machinery import SourceFileLoader
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = str(Path(__file__).resolve().parent.parent / "wazuh-lab")
spec = importlib.util.spec_from_loader("wazuh_lab", SourceFileLoader("wazuh_lab", SCRIPT))
wl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wl)

NET = ipaddress.ip_network("10.77.1.0/24")


def lab(topology, memory=(), ref="v5.0.0", agent=False):
    return wl.build_lab("demo", topology, NET, "box", ref, memory, agent=agent)


def write_scenario(folder, settings=""):
    defaults = {"format": "1", "name": '"test"', "title": '"Test"', "wazuh": '"5.0"'}
    lines = [f"{key} = {value}" for key, value in defaults.items() if not settings.startswith(key)]
    (folder / "scenario.toml").write_text("\n".join([*lines, settings]))
    for step in wl.SCENARIO_STEPS:
        (folder / f"{step}.yml").write_text("---\n")


class LabTest(unittest.TestCase):
    def test_aio_runs_every_component_on_one_machine(self):
        demo = lab("aio")
        self.assertEqual(wl.lab_components(demo), ["indexer", "manager", "dashboard"])
        self.assertEqual({wl.component_ip(demo, c) for c in wl.lab_components(demo)},
                         {"10.77.1.10"})

    def test_distributed_puts_indexer_and_dashboard_together(self):
        demo = lab("distributed")
        self.assertEqual(wl.component_ip(demo, "manager"), "10.77.1.10")
        self.assertEqual(wl.component_ip(demo, "indexer"), "10.77.1.11")
        self.assertEqual(wl.component_ip(demo, "dashboard"), "10.77.1.11")

    def test_distributed_inventory(self):
        text = wl.render_inventory(lab("distributed"))
        self.assertIn("[managers]\nmanager ansible_host=10.77.1.10", text)
        self.assertIn("[indexers]\nindexer ansible_host=10.77.1.11", text)
        self.assertIn("[dashboards]\ndashboard ansible_host=10.77.1.11", text)

    def test_wazuh_4_inventory(self):
        self.assertIn("[aio]\nwazuh ansible_host=10.77.1.10",
                      wl.render_inventory(lab("aio", ref="v4.14.12")))
        demo = lab("distributed", ref="v4.14.12")
        text = wl.render_inventory(demo)
        self.assertIn("[managers]\nmanager ansible_host=10.77.1.10", text)
        self.assertIn("[wi_cluster]\nwi1 ansible_host=10.77.1.11", text)
        self.assertEqual(wl.component_ip(demo, "manager"), "10.77.1.10")
        self.assertEqual(wl.component_ip(demo, "indexer"), "10.77.1.11")
        self.assertEqual(wl.component_ip(demo, "dashboard"), "10.77.1.11")

    def test_agent_is_one_more_machine(self):
        for ref in ("v5.0.0", "v4.14.12"):
            for topology, ip in (("aio", "10.77.1.11"), ("distributed", "10.77.1.12")):
                plain, demo = lab(topology, ref=ref), lab(topology, ref=ref, agent=True)
                self.assertEqual(demo["machines"][:-1], plain["machines"])
                self.assertEqual(demo["machines"][-1], {**wl.AGENT, "ip": ip,
                                                        "hosts": [["agents", "agent"]]})
                self.assertEqual(wl.lab_components(demo)[-1], "agent")
                self.assertEqual(wl.controller(demo), wl.controller(plain))
                self.assertIn(f"[agents]\nagent ansible_host={ip} private_ip={ip} "
                              "ansible_ssh_private_key_file=/home/vagrant/wazuh-lab/keys/agent\n",
                              wl.render_inventory(demo))
                self.assertNotIn("agent", wl.render_inventory(plain))
                self.assertIsNone(wl.agent_machine(plain))
        self.assertEqual(len(wl.TOPOLOGIES["aio"]["machines"]), 1)
        demo = lab("aio", [("agent", 2048)], agent=True)
        self.assertEqual([m["memory_mb"] for m in demo["machines"]], [8192, 2048])
        self.assertEqual(wl.AGENT["memory_mb"], 1024)
        with self.assertRaises(wl.LabError):
            lab("aio", [("agent", 2048)])

    def test_agent_playbooks(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "ansible") as ansible, \
                mock.patch.object(wl, "ssh"), mock.patch.object(wl, "fetch_state"), \
                mock.patch.object(wl, "pack"), mock.patch("builtins.print"):
            demo = lab("distributed", agent=True)
            wl.install_wazuh(demo, Path(folder), use_cache=False)
            self.assertEqual(ansible.call_args_list, [
                mock.call(demo, "../playbooks/wazuh-5-addresses.yml", "wazuh-distributed.yml"),
                mock.call(demo, "wazuh-agent.yml", "-e",
                          "wazuh_enrollment_token_address=10.77.1.10")])
            ansible.reset_mock()
            old = lab("aio", ref="v4.14.12", agent=True)
            wl.install_wazuh(old, Path(folder), use_cache=False)
            [call] = ansible.call_args_list
            self.assertEqual(call.args[-3:], ("../playbooks/wazuh-4-passwords.yml",
                                              "../playbooks/wazuh-aio-indexer.yml",
                                              "../playbooks/wazuh-4-agent.yml"))
            self.assertEqual(call.args[1:6], ("--become", "-e", "@../playbooks/wazuh-4-vars.yml",
                                             "../playbooks/wazuh-4-certificates.yml",
                                             "playbooks/wazuh-single.yml"))
            ansible.reset_mock()
            wl.install_wazuh(lab("aio", ref="v4.14.12"), Path(folder), use_cache=False)
            self.assertNotIn("../playbooks/wazuh-4-agent.yml", ansible.call_args.args)

    def test_agent_state(self):
        self.assertEqual(wl.agent_state("active\nenrolled\n"), (True, "enrolled"))
        self.assertEqual(wl.agent_state("active\n"),
                         (False, "running, but not enrolled in the manager"))
        self.assertEqual(wl.agent_state("inactive\nenrolled\n"), (False, "service inactive"))
        self.assertEqual(wl.agent_state(""), (False, "the machine does not answer"))

    def test_ssh_names_the_machines(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "vagrant", return_value=0) as vagrant, \
                mock.patch("sys.stderr") as stderr:
            (Path(folder) / "demo").mkdir()
            demo = lab("distributed", agent=True)
            wl.save_lab(demo)
            self.assertEqual(wl.main(["ssh", "demo", "agent"]), 0)
            vagrant.assert_called_once_with(demo, "ssh", "agent", check=False)
            self.assertEqual(wl.main(["ssh", "demo", "indexer"]), 1)
            self.assertIn("(manager, indexer-dashboard, agent)",
                          "".join(c.args[0] for c in stderr.write.call_args_list))

    def test_exposed_ports(self):
        demo = lab("distributed", agent=True)
        wl.expose(demo, lambda first: first)
        self.assertEqual([m.get("forwarded_ports") for m in demo["machines"]], [
            [{"name": "manager API", "guest": 55000, "host": 55000},
             *({"name": f"agent port {n}", "guest": n, "host": n} for n in (1514, 1515, 1517))],
            [{"name": "indexer API", "guest": 9200, "host": 9200, "guest_ip": "10.77.1.11"},
             {"name": "dashboard", "guest": 443, "host": 8443}], None])
        old = lab("aio", ref="v4.14.12")
        wl.expose(old, lambda first: first + 1)
        self.assertEqual([(p["guest"], p["host"]) for p in wl.forwarded_ports(old)],
                         [(9200, 9201), (55000, 55001), (1514, 1515), (1515, 1516), (443, 8444)])
        self.assertNotIn("guest_ip", wl.forwarded_ports(old)[0])  # it listens on every address
        self.assertEqual(wl.forwarded_ports(lab("aio")), [])

    def test_exposed_labs_tell_the_certificates_the_address_of_the_host(self):
        self.assertNotIn("lab_host_addresses", wl.render_inventory(lab("aio")))
        self.assertTrue(wl.render_inventory(lab("aio"), ["192.168.1.20"]).endswith(
            "\nlab_host_addresses=[\"192.168.1.20\"]\n"))
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "ansible"), \
                mock.patch.object(wl, "ssh"), mock.patch.object(wl, "fetch_state"), \
                mock.patch.object(wl, "pack"), mock.patch("builtins.print"), \
                mock.patch.object(wl, "host_address", return_value="192.168.1.20"):
            for ref, exposed, expected in (("v4.14.12", True, True), ("v4.14.12", False, False),
                                           ("v5.0.0", True, True)):
                demo = lab("aio", ref=ref)
                if exposed:
                    wl.expose(demo, lambda first: first)
                wl.install_wazuh(demo, Path(folder), use_cache=False)
                inventory = (Path(folder) / "inventory.ini").read_text()
                self.assertEqual("192.168.1.20" in inventory, expected, (ref, exposed))

    def test_free_port_skips_other_labs_and_busy_ports(self):
        reserved = {8443}
        self.assertEqual(wl.free_port(8443, reserved, lambda port: port != 8444), 8445)
        self.assertEqual(wl.free_port(8443, reserved, lambda port: True), 8444)
        with self.assertRaises(wl.LabError):
            wl.free_port(65535, {65535}, lambda port: True)
        with wl.socket.socket() as listener:
            listener.bind(("0.0.0.0", 0))
            listener.listen()
            port = listener.getsockname()[1]
            self.assertFalse(wl.port_is_free(port))
            self.assertTrue(wl.port_answers(port))
        self.assertTrue(wl.port_is_free(port))
        self.assertFalse(wl.port_answers(port))

    def test_a_second_exposed_lab_gets_other_ports(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "require_host"), mock.patch("builtins.print"), \
                mock.patch.object(wl, "host_networks", return_value=[]), \
                mock.patch.object(wl, "port_is_free", return_value=True), \
                mock.patch.object(wl, "check_memory"), mock.patch.object(wl, "machine_states"), \
                mock.patch.object(wl, "vagrant"), mock.patch.object(wl, "print_access"), \
                mock.patch.object(wl, "print_verification", return_value=0), \
                mock.patch.object(wl, "fetch_ansible"), mock.patch.object(wl, "install_wazuh"):
            for name in ("one", "two", "three"):
                (Path(folder) / name / "wazuh-ansible").mkdir(parents=True)
            wl.main(["up", "one", "--expose"])
            wl.main(["up", "two"])
            wl.main(["up", "three", "--expose"])
            ports = {name: [p["host"] for p in wl.forwarded_ports(wl.load_lab(name))]
                     for name in ("one", "two", "three")}
            self.assertEqual(ports, {"one": [9200, 55000, 1514, 1515, 1517, 8443], "two": [],
                                     "three": [9201, 55001, 1516, 1518, 1519, 8444]})

    def test_latest_tag(self):
        tags = ["v4.9.2", "v4.14.9", "v4.14.12", "v4.14.13-rc1", "v5.0.0", "v5.1.0-beta1"]
        self.assertEqual(wl.latest_tag("4", tags), "v4.14.12")
        self.assertEqual(wl.latest_tag("4.9", tags), "v4.9.2")
        self.assertEqual(wl.latest_tag("5", tags), "v5.0.0")
        with self.assertRaises(wl.LabError):
            wl.latest_tag("4.1", tags)

    def test_versions(self):
        for text, version in (("4", "4"), ("4.x", "4"), ("4.14.x", "4.14"), ("4.14.12",) * 2):
            self.assertEqual(wl.wazuh_version(text), version)
        for bad in ("3", "4.", "v4", "4.14.12.1", "latest", ""):
            with self.assertRaises(wl.argparse.ArgumentTypeError):
                wl.wazuh_version(bad)

    def test_credentials_are_private_and_kept(self):
        with tempfile.TemporaryDirectory() as folder:
            directory = Path(folder) / "credentials"
            wl.write_credentials(directory)
            first = {p.name: p.read_text() for p in directory.iterdir()}
            wl.write_credentials(directory)
            self.assertEqual({p.name: p.read_text() for p in directory.iterdir()}, first)
            self.assertEqual(set(first), set(wl.CREDENTIALS_4))
            if not wl.WINDOWS:  # it has no such modes; the user's folder is private
                self.assertEqual({p.stat().st_mode & 0o777 for p in directory.iterdir()}, {0o600})
            for password in first.values():
                self.assertRegex(password.strip(), r"^[A-Za-z0-9]{12}\.[A-Za-z0-9]{12}$")

    def test_index_gives_the_newest_revision(self):
        def stanza(name, version, filename):
            return (f"Package: {name}\nArchitecture: amd64\nVersion: {version}\n"
                    f"Filename: pool/{filename}\nSize: 5\nSHA256: abc")
        index = "\n\n".join([stanza("filebeat", "7.10.2-1", "one.deb"),
                             stanza("filebeat", "7.10.2-2", "two.deb"),
                             stanza("filebeat", "7.10.2", "oss.deb"),
                             stanza("filebeat", "7.10.20-9", "other.deb")])
        [package] = wl.packages_from_index(index, "amd64", [("filebeat", "7.10.2")])
        self.assertEqual(package["file"], "filebeat_7.10.2-2_amd64.deb")
        self.assertTrue(package["url"].endswith("/4.x/apt/pool/two.deb"))
        with self.assertRaises(wl.LabError):
            wl.packages_from_index(index, "amd64", [("wazuh-manager", "4.14.12")])

    def test_each_machine_gets_its_own_packages(self):
        files = {"indexer": ["i"], "manager": ["m", "f"], "dashboard": ["d"]}
        for ref in ("v5.0.0", "v4.14.12"):
            self.assertEqual(wl.packages_by_machine(lab("aio", ref=ref), files),
                             {"wazuh": ["i", "m", "f", "d"]})
            self.assertEqual(wl.packages_by_machine(lab("distributed", ref=ref), files),
                             {"manager": ["m", "f"], "indexer-dashboard": ["i", "d"]})
            self.assertEqual(wl.packages_by_machine(lab("distributed", ref=ref, agent=True),
                                                    {**files, "agent": ["a"]}),
                             {"manager": ["m", "f"], "indexer-dashboard": ["i", "d"],
                              "agent": ["a"]})

    def test_ansible_runs_on_the_manager(self):
        for ref in ("v5.0.0", "v4.14.12"):
            demo = lab("distributed", ref=ref)
            self.assertEqual(wl.controller(demo)["name"], "manager")
            lines = wl.render_inventory(demo).splitlines()
            for line in lines:
                if line.startswith("manager "):
                    self.assertIn("ansible_connection=local", line)
                elif "ansible_host=" in line:
                    self.assertIn("/keys/indexer-dashboard", line)

    def test_pack_and_unpack(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)):
            demo = lab("distributed")
            key = wl.machine_key(demo, demo["machines"][1])
            key.parent.mkdir(parents=True)
            key.write_text("key")
            playbooks = Path(folder) / "wazuh-ansible"
            secret = playbooks / "deployment-credentials/PASSWORD"
            secret.parent.mkdir(parents=True)
            secret.write_text("old")
            with tarfile.open(fileobj=io.BytesIO(wl.pack(
                    demo, {"wazuh-ansible": playbooks, "playbooks": wl.REPO / "playbooks"}))) as archive:
                modes = {e.name: e.mode for e in archive if e.isfile()}
            self.assertEqual(modes["keys/indexer-dashboard"], 0o600)
            self.assertEqual(modes["wazuh-ansible/deployment-credentials/PASSWORD"], 0o600)
            self.assertIn("playbooks/setup.sh", modes)

            secret.chmod(0o400)  # the playbooks leave read-only files, which are replaced all the same
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w") as archive:
                entry = tarfile.TarInfo("deployment-credentials/PASSWORD")
                entry.size, entry.mode = 3, 0o600
                archive.addfile(entry, io.BytesIO(b"new"))
            wl.unpack_state(buffer.getvalue(), playbooks)
            self.assertEqual(secret.read_text(), "new")
            if not wl.WINDOWS:  # it has no such modes; the user's folder is private
                self.assertEqual(secret.stat().st_mode & 0o777, 0o600)

    def test_local_urls_only_replace_the_cached_packages(self):
        listing = 'a_deb: "https://x/pool/a_5.0.0_amd64.deb"\na_rpm: "https://x/yum/a-5.0.0.rpm"\n'
        self.assertEqual(wl.local_urls(listing, {"manager": ["/c/a_5.0.0_amd64.deb"]}, "/var/tmp/w"),
                         'a_deb: "file:///var/tmp/w/a_5.0.0_amd64.deb"\n'
                         'a_rpm: "https://x/yum/a-5.0.0.rpm"\n')

    def test_cache_downloads_once_and_replaces_damaged_files(self):
        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "source.deb"
            source.write_bytes(b"package")
            package = {"file": "p.deb", "url": source.as_uri(), "size": 7,
                       "sha256": hashlib.sha256(b"package").hexdigest()}
            cache = Path(folder) / "cache"
            with mock.patch.object(wl, "CACHE", cache), mock.patch("builtins.print"):
                wl.cache_package(package)
                with mock.patch.object(wl, "fetch", side_effect=AssertionError("downloaded")):
                    wl.cache_package(package)
                (cache / "p.deb").write_bytes(b"damaged")
                wl.cache_package(package)
                self.assertEqual((cache / "p.deb").read_bytes(), b"package")
                source.write_bytes(b"changed")
                (cache / "p.deb").unlink()
                with self.assertRaises(wl.LabError):
                    wl.cache_package(package)
                self.assertEqual(list(cache.iterdir()), [])

    def test_memory_overrides_leave_the_topology_alone(self):
        demo = lab("distributed", [("", 3072), ("manager", 2048)])
        self.assertEqual([m["memory_mb"] for m in demo["machines"]], [2048, 3072])
        self.assertEqual(wl.TOPOLOGIES["distributed"]["machines"][0]["memory_mb"], 4096)
        with self.assertRaises(wl.LabError):
            lab("aio", [("manager", 2048)])

    def test_subnet_avoids_labs_and_host_routes(self):
        labs = [{"subnet": "10.77.1.0/24"}]
        routes = [ipaddress.ip_network("10.77.2.0/23")]
        self.assertEqual(str(wl.pick_subnet(None, labs, routes)), "10.77.4.0/24")
        with self.assertRaises(wl.LabError):
            wl.pick_subnet(NET, labs, [])

    def test_names(self):
        self.assertEqual(wl.valid_name("lab-1"), "lab-1")
        for bad in ("", "Lab", "-a", "a-", "../x", "a" * 31):
            with self.assertRaises(wl.argparse.ArgumentTypeError):
                wl.valid_name(bad)

    def test_a_refused_lab_leaves_nothing_behind(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "require_host"), \
                mock.patch.object(wl, "host_networks", return_value=[]), \
                mock.patch.object(wl, "free_memory_mb", return_value=2000), \
                mock.patch("sys.stderr"):
            self.assertEqual(wl.main(["up", "demo"]), 1)
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_no_cache_drops_the_urls_of_a_cached_run(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "ansible") as ansible, \
                mock.patch.object(wl, "ssh"), mock.patch.object(wl, "fetch_state"), \
                mock.patch("builtins.print"):
            urls = Path(folder) / wl.URLS_FILE
            urls.parent.mkdir(parents=True)
            urls.write_text('x: "file:///var/tmp/wazuh-lab/x.deb"')
            demo = lab("aio")
            wl.install_wazuh(demo, Path(folder), use_cache=False)
            self.assertFalse(urls.exists())
            ansible.assert_called_once_with(demo, "../playbooks/wazuh-5-addresses.yml",
                                            "wazuh-aio.yml", "../playbooks/wazuh-aio-indexer.yml")

    def test_up_never_redeploys_by_itself(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "require_host"), mock.patch("builtins.print"), \
                mock.patch.object(wl, "check_memory"), mock.patch.object(wl, "machine_states"), \
                mock.patch.object(wl, "vagrant"), mock.patch.object(wl, "print_access"), \
                mock.patch.object(wl, "print_verification", return_value=0), \
                mock.patch.object(wl, "install_wazuh") as install:
            (Path(folder) / "demo/wazuh-ansible").mkdir(parents=True)
            wl.save_lab(lab("aio"))
            wl.main(["up", "demo"])
            self.assertEqual(install.call_count, 1)
            wl.main(["up", "demo"])
            self.assertEqual(install.call_count, 1)
            wl.main(["up", "demo", "--redeploy"])
            self.assertEqual(install.call_count, 2)

    def test_resuming_removes_what_a_failed_start_left(self):
        states = {"wazuh": "not_created", "agent": "not_created"}
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "require_host"), mock.patch("builtins.print"), \
                mock.patch.object(wl, "host_networks", return_value=[]), \
                mock.patch.object(wl, "check_memory"), mock.patch.object(wl, "fetch_ansible"), \
                mock.patch.object(wl, "machine_states", side_effect=lambda lab: dict(states)), \
                mock.patch.object(wl, "print_access"), mock.patch("sys.stderr"), \
                mock.patch.object(wl, "print_verification", return_value=0), \
                mock.patch.object(wl, "install_wazuh"), \
                mock.patch.object(wl, "vagrant", side_effect=wl.LabError("no")) as vagrant:
            (Path(folder) / "demo/wazuh-ansible").mkdir(parents=True)
            self.assertEqual(wl.main(["up", "demo", "--agent"]), 1)  # a new lab has nothing to remove
            self.assertEqual([c.args[1:] for c in vagrant.call_args_list], [("up",)])
            vagrant.reset_mock(side_effect=True)
            states["wazuh"] = "running"  # what exists is left alone
            self.assertEqual(wl.main(["up", "demo"]), 0)
            self.assertEqual([(c.args[1:], c.kwargs) for c in vagrant.call_args_list], [
                (("destroy", "--force", "agent"), {"check": False, "quiet": True}),
                (("up",), {})])

    def test_virtualbox_failures_say_what_to_clean(self):
        demo = wl.build_lab("demo", "aio", NET, "box", "v5.0.0", provider="virtualbox", agent=True)
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "wazuh-lab-demo-agent").mkdir()
            (Path(folder) / "wazuh-lab-demo-wazuh").mkdir()
            text = "\n".join(wl.cleanup_hints(demo, {"agent": "not_created"}, ["wazuh-lab-demo-wazuh"],
                                              Path(folder), kvm=True))
            self.assertIn('VBoxManage unregistervm "wazuh-lab-demo-wazuh" --delete', text)
            self.assertIn(f"The folder {Path(folder) / 'wazuh-lab-demo-agent'} is left", text)
            self.assertIn("KVM is running machines", text)
            self.assertIn("wazuh-lab destroy demo", text)
            text = "\n".join(wl.cleanup_hints(demo, {"wazuh": "running", "agent": "poweroff"},
                                              ["wazuh-lab-demo-wazuh"], Path(folder), kvm=False))
            for absent in ("unregistervm", "is left", "KVM"):  # Vagrant manages both machines
                self.assertNotIn(absent, text)
        failure = mock.patch.object(wl, "vagrant", side_effect=wl.LabError("vagrant up failed"))
        with failure, mock.patch.object(wl, "virtualbox_cleanup", return_value=["hints"]):
            with self.assertRaisesRegex(wl.LabError, "vagrant up failed\nhints"):
                wl.start_machines(demo)
            with self.assertRaisesRegex(wl.LabError, "^vagrant up failed$"):
                wl.start_machines(lab("aio"))  # libvirt
        vms = '"wazuh-lab-demo-wazuh" {0b3c}\n"Other" {11aa}\n'
        properties = "API version: 7_1\nDefault machine folder:          /home/u/VirtualBox VMs\n"
        with mock.patch.object(wl, "machine_states", side_effect=wl.LabError("no")), \
                mock.patch.object(wl, "running_machines", return_value=[]), \
                mock.patch.object(wl, "output", side_effect=lambda command: {
                    "systemproperties": properties, "vms": vms}[command[-1]]):
            self.assertIn('VBoxManage unregistervm "wazuh-lab-demo-wazuh" --delete',
                          "\n".join(wl.virtualbox_cleanup(demo)))

    def test_log_gets_what_the_command_and_its_programs_print(self):
        # In another process: the log takes over its output, which here is that of the tests.
        with tempfile.TemporaryDirectory() as folder:
            log = Path(folder) / "up.log"
            program = (
                "import importlib.util, subprocess, sys\n"
                "from importlib.machinery import SourceFileLoader\n"
                f"loader = SourceFileLoader('wazuh_lab', {SCRIPT!r})\n"
                "wl = importlib.util.module_from_spec(\n"
                "    importlib.util.spec_from_loader('wazuh_lab', loader))\n"
                "loader.exec_module(wl)\n"
                f"with wl.logged({str(log)!r}, 'title'):\n"
                "    print('from the command')\n"
                "    subprocess.run([sys.executable, '-u', '-c', 'import sys; print(1); "
                "print(2, file=sys.stderr)'])\n"
                "    print('an error', file=sys.stderr)\n"
                "print('after')\n")
            for _ in range(2):  # the second run adds to the file
                run = subprocess.run([sys.executable, "-B", "-c", program], capture_output=True,
                                     text=True)
                self.assertEqual(run.stderr, "")
            printed = "from the command\n1\n2\nan error\n"
            self.assertEqual(run.stdout, printed + "after\n")
            first, second = log.read_text().split("====")[1:]
            self.assertEqual(first.split("\n", 1)[1], printed)
            self.assertEqual(second.split("\n", 1)[1], printed)
            self.assertIn("title", second)

            # A command that fails before it creates anything, whatever this host has.
            run = subprocess.run(
                [sys.executable, "-B", SCRIPT, "up", "demo", "--memory", "none=2048", "--log",
                 str(log)], capture_output=True, text=True,
                env={**os.environ, "WAZUH_LAB_HOME": folder})
            self.assertEqual(run.returncode, 1)
            self.assertIn("wazuh-lab: ", run.stdout)
            self.assertTrue(log.read_text().endswith("wazuh-lab up demo\n" + run.stdout))
            self.assertEqual(sorted(p.name for p in Path(folder).iterdir()), ["up.log"])

    def test_describe_state(self):
        demo = lab("distributed")
        names = ["wazuh-lab-demo-manager", "wazuh-lab-demo-indexer-dashboard"]
        self.assertEqual(wl.describe_state(demo, []), "not deployed")
        demo["deployed"] = True
        self.assertEqual([wl.describe_state(demo, names[:n]) for n in range(3)],
                         ["stopped", "partly running", "running"])

    def test_unclaimed_memory(self):
        stats = ("Domain: 'a'\n  balloon.current=8388608\n  balloon.maximum=8388608\n"
                 "  balloon.rss=2097152\n\nDomain: 'b'\n  balloon.current=1048576\n"
                 "  balloon.rss=1148576\n\nDomain: 'c'\n  balloon.current=1048576\n")
        self.assertEqual(wl.unclaimed_memory_mb(stats), 6144)
        self.assertEqual(wl.unclaimed_memory_mb(""), 0)

    def test_windows_routes(self):
        routes = wl.parse_windows_routes("""IPv4-Routentabelle
===========================================================================
Aktive Routen:
     Netzwerkziel    Netzwerkmaske          Gateway    Schnittstelle Metrik
          0.0.0.0          0.0.0.0      192.168.1.1     192.168.1.20     25
        127.0.0.0        255.0.0.0   Auf Verbindung         127.0.0.1    331
      192.168.1.0    255.255.255.0   Auf Verbindung      192.168.1.20    281
     192.168.57.1  255.255.255.255   Auf Verbindung      192.168.57.1    281
""")
        self.assertEqual([str(r) for r in routes],
                         ["127.0.0.0/8", "192.168.1.0/24", "192.168.57.1/32"])
        self.assertEqual(str(wl.pick_subnet(None, [], routes, "virtualbox")), "192.168.58.0/24")

    def test_virtualbox_networks_are_used_again(self):
        interfaces = """Name:            vboxnet0
GUID:            786f6276-656e-4074-8000-0a0027000000
DHCP:            Disabled
IPAddress:       192.168.57.1
NetworkMask:     255.255.255.0
IPV6Address:     fe80::800:27ff:fe00:0
"""
        routes = '[{"dst": "192.168.57.0/24"}, {"dst": "10.0.0.0/8"}]'
        with mock.patch.object(wl, "WINDOWS", False), \
                mock.patch.object(wl, "output", side_effect=[routes, interfaces]):
            self.assertEqual(wl.host_networks("virtualbox"), [ipaddress.ip_network("10.0.0.0/8")])

    def test_virtualbox_memory_counts_what_machines_were_given(self):
        machines = "Name: a\nMemory size:                 4096MB\nName: b\nMemory size 1024MB\n"
        with mock.patch.object(wl, "output", return_value=machines), \
                mock.patch.object(wl, "host_memory_mb", return_value=(16000, 15000)):
            self.assertEqual(wl.free_memory_mb("virtualbox"), 16000 - 4096 - 1024)

    def test_running_virtualbox_machines(self):
        listing = '"wazuh-lab-demo-wazuh" {0b3c}\n"My other VM" {11aa}\n'
        with mock.patch.object(wl, "output", return_value=listing):
            self.assertEqual(wl.running_machines("virtualbox"),
                             ["wazuh-lab-demo-wazuh", "My other VM"])

    def test_vmware_networks_are_used_again(self):
        ipconfig = """
Windows-IP-Konfiguration

Ethernet-Adapter VMware Network Adapter VMnet2:

   Verbindungsspezifisches DNS-Suffix:
   Verbindungslokale IPv6-Adresse  . : fe80::813b:a1f:a317:70e8%6
   IPv4-Adresse  . . . . . . . . . . : 10.77.1.1
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
   Standardgateway . . . . . . . . . :

Ethernet-Adapter VMware Network Adapter VMnet3:

   Medienstatus. . . . . . . . . . . : Medium getrennt

Ethernet-Adapter VMware Network Adapter VMnet8:

   IPv4-Adresse  . . . . . . . . . . : 192.168.144.1
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0

Ethernet-Adapter Ethernet:

   IPv4-Adresse  . . . . . . . . . . : 192.168.1.20
   Subnetzmaske  . . . . . . . . . . : 255.255.255.0
"""
        self.assertEqual(wl.parse_vmware_networks(ipconfig), [NET])
        self.assertEqual(wl.parse_vmware_networks(ipconfig.replace("\n", "\r\n")), [NET])
        route = "  10.77.1.0  255.255.255.0  On-link  10.77.1.1  291\n" \
                "  192.168.144.0  255.255.255.0  On-link  192.168.144.1  291\n"
        nat = ipaddress.ip_network("192.168.144.0/24")
        with mock.patch.object(wl, "WINDOWS", True), \
                mock.patch.object(wl, "output", side_effect=[route, ipconfig]):
            self.assertEqual(wl.host_networks("vmware_desktop"), [nat])
        routes = ('[{"dst": "default", "dev": "eth0"}, {"dst": "10.77.1.0/24", "dev": "vmnet2"}, '
                  '{"dst": "192.168.144.0/24", "dev": "vmnet8"}]')
        with mock.patch.object(wl, "WINDOWS", False), \
                mock.patch.object(wl, "output", return_value=routes):
            self.assertEqual(wl.host_networks("vmware_desktop"), [nat])
            self.assertEqual(wl.host_networks("libvirt"), [NET, nat])

    def test_vmware_failures_name_a_network_to_use(self):
        demo = wl.build_lab("demo", "aio", NET, "box", "v5.0.0", provider="vmware_desktop")
        other = ipaddress.ip_network("192.168.105.0/24")
        self.assertIn("--subnet 192.168.105.0/24", "\n".join(wl.vmware_network_hints(demo, [other])))
        self.assertIn("Virtual Network Editor", "\n".join(wl.vmware_network_hints(demo, [])))
        self.assertEqual(wl.vmware_network_hints(demo, [other, NET]), [])  # it failed for another reason
        with mock.patch.object(wl, "vagrant", side_effect=wl.LabError("vagrant up failed")), \
                mock.patch.object(wl, "WINDOWS", True), \
                mock.patch.object(wl, "output", return_value=""):
            with self.assertRaisesRegex(wl.LabError, "vagrant up failed\n\nIf Vagrant could not"):
                wl.start_machines(demo)

    def test_running_vmware_machines(self):
        with tempfile.TemporaryDirectory() as folder:
            vmx = Path(folder) / "ubuntu.vmx"
            vmx.write_text('.encoding = "UTF-8"\ndisplayName = "wazuh-lab-demo-wazuh"\n'
                           'memsize = "8192"\nnumvcpus = "2"\n')
            listing = f"Total running VMs: 2\n{vmx}\n{Path(folder) / 'gone.vmx'}\n"
            with mock.patch.object(wl, "output", return_value=listing), \
                    mock.patch.object(wl, "host_memory_mb", return_value=(16000, 15000)):
                self.assertEqual(wl.running_machines("vmware_desktop"), ["wazuh-lab-demo-wazuh"])
                self.assertEqual(wl.free_memory_mb("vmware_desktop"), 16000 - 8192)
        self.assertEqual(wl.parse_vmx(""), ("", 0))

    def test_vmware_does_not_expose_an_indexer_it_cannot_reach(self):
        for provider, topology, exposed in (("vmware_desktop", "distributed", False),
                                            ("vmware_desktop", "aio", True),
                                            ("virtualbox", "distributed", True)):
            demo = wl.build_lab("demo", topology, NET, "box", "v5.0.0", provider=provider)
            wl.expose(demo, lambda port: port)
            guests = [port["guest"] for port in wl.forwarded_ports(demo)]
            self.assertEqual(9200 in guests, exposed, (provider, topology))
            self.assertIn(443, guests)

    def test_default_provider(self):
        for windows, installed, provider in (
                (True, (), "virtualbox"), (True, ("vmrun",), "vmware_desktop"),
                (True, ("vmrun", "VBoxManage"), "virtualbox"), (False, (), "libvirt"),
                (False, ("vmrun",), "vmware_desktop"), (False, ("virsh", "vmrun"), "libvirt")):
            with mock.patch.object(wl, "WINDOWS", windows), \
                    mock.patch.object(wl.shutil, "which", side_effect=lambda name, path=None:
                                      name if name in installed else None):
                self.assertEqual(wl.default_provider(), provider, (windows, installed))

    def test_every_provider_has_a_box_and_subnets(self):
        self.assertEqual(set(wl.DEFAULT_BOXES), set(wl.PROVIDERS))
        self.assertEqual(set(wl.SUBNETS), set(wl.PROVIDERS))

    def test_doctor_checks_vmware(self):
        def checks(plugins, port):
            run = mock.Mock(returncode=0, stdout=plugins, stderr="")
            with mock.patch.object(wl.subprocess, "run", return_value=run), \
                    mock.patch.object(wl, "port_answers", return_value=port):
                return {name: ok for name, ok, _ in wl.doctor_checks("vmware_desktop")}
        self.assertEqual({k: v for k, v in checks("No plugins installed.", False).items() if not v},
                         {"vagrant-vmware-desktop": False, "Vagrant VMware Utility": False})
        found = checks("vagrant-vmware-desktop (3.0.5, global)", True)
        self.assertTrue(found["vagrant-vmware-desktop"] and found["Vagrant VMware Utility"])

    def test_host_memory(self):  # reads that of the host that runs the tests
        total, available = wl.host_memory_mb()
        self.assertGreater(available, 0)
        self.assertGreater(total, available)

    def test_spare_cpu_only_on_top_of_hyper_v(self):
        for hyperv, spare in ((True, "1"), (False, "0")):
            with mock.patch.object(wl, "windows_hypervisor", return_value=hyperv), \
                    mock.patch.object(wl.subprocess, "run") as run:
                run.return_value.returncode = 0
                wl.vagrant(lab("aio"), "up")
            self.assertEqual(run.call_args.kwargs["env"]["WAZUH_LAB_SPARE_CPU"], spare)

    def test_known_hosts_is_quoted_only_when_it_has_spaces(self):
        for folder, option in (("/labs/demo", "UserKnownHostsFile=/labs/demo/known_hosts"),
                               ("/my labs/demo", 'UserKnownHostsFile="/my labs/demo/known_hosts"')):
            with mock.patch.object(wl, "lab_dir", return_value=Path(folder)), \
                    mock.patch.object(wl.subprocess, "run") as run:
                run.return_value.returncode = 0
                wl.ssh(lab("aio"), lab("aio")["machines"][0], "true")
            self.assertIn(option, run.call_args.args[0])

    def test_verification_retries_until_wazuh_answers(self):
        failed, passed = [("dashboard", False, "HTTP 503")], [("dashboard", True, "status green")]
        for wait, results, code in ((600, [failed, failed, passed], 0), (0, [failed], 1)):
            with mock.patch.object(wl, "verify_lab", side_effect=results) as verify, \
                    mock.patch.object(wl.time, "sleep"), mock.patch("builtins.print"):
                self.assertEqual(wl.print_verification(lab("aio"), wait=wait), code)
            self.assertEqual(verify.call_count, len(results))

    def test_windows_hypervisor(self):  # asks the host that runs the tests
        self.assertIsInstance(wl.windows_hypervisor(), bool)
        with mock.patch.object(wl, "WINDOWS", False):
            self.assertFalse(wl.windows_hypervisor())

    def test_host_networks(self):  # the same
        self.assertTrue(wl.host_networks("libvirt"))

    def test_architectures(self):
        for name, arch in (("x86_64", "amd64"), ("AMD64", "amd64"), ("ARM64", "arm64")):
            with mock.patch.object(wl.platform, "machine", return_value=name):
                self.assertEqual(wl.package_architecture(), arch)

    def test_files_for_the_machines_have_unix_line_ends(self):
        with tempfile.TemporaryDirectory() as folder:
            wl.write_text(Path(folder) / "a", "1\n2\n")
            self.assertEqual((Path(folder) / "a").read_bytes(), b"1\n2\n")
        for file in [*(wl.REPO / "playbooks").iterdir(), wl.REPO / "wazuh-lab"]:
            self.assertNotIn(b"\r", file.read_bytes(), file.name)

    def test_labs_from_before_virtualbox(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)):
            (Path(folder) / "demo").mkdir()
            old = lab("aio")
            del old["provider"]
            wl.save_lab(old)
            self.assertEqual(wl.load_lab("demo")["provider"], "libvirt")

    def test_scenarios_are_checked(self):
        with tempfile.TemporaryDirectory() as folder:
            folder = Path(folder)
            with self.assertRaisesRegex(wl.LabError, "no scenario.toml"):
                wl.read_scenario(folder)
            write_scenario(folder)
            self.assertEqual(wl.read_scenario(folder)["name"], "test")
            for line, problem in (("format = 2", "format = 1"), ("format = ", "Could not read"),
                                  ('format = 1\ntopologi = "aio"', "'topologi' is not a setting"),
                                  ('format = 1\nagent = "yes"', "'agent' has the wrong type"),
                                  ("format = 1", "'name' is missing")):
                (folder / "scenario.toml").write_text(line)
                with self.assertRaisesRegex(wl.LabError, problem):
                    wl.read_scenario(folder)
            for line, problem in (('wazuh = "latest"', "'wazuh' is not a version"),
                                  ('topology = "big"', "'topology' is not one of"),
                                  ('name = "../labs"', "'name' has more than")):
                write_scenario(folder, line)
                with self.assertRaisesRegex(wl.LabError, problem):
                    wl.read_scenario(folder)
            write_scenario(folder)
            (folder / "verify.yml").unlink()
            with self.assertRaisesRegex(wl.LabError, "verify.yml is missing"):
                wl.read_scenario(folder)

    def test_scenarios_choose_what_the_user_does_not(self):
        scenario = {"name": "test", "wazuh": "5.0"}
        self.assertEqual(wl.scenario_settings(scenario, None, None), ("aio", "v5.0.0"))
        self.assertEqual(wl.scenario_settings(scenario, "distributed", "v5.0.3"),
                         ("distributed", "v5.0.3"))
        self.assertEqual(wl.scenario_settings(scenario, None, "main"), ("aio", "main"))
        for ref in ("v4.14.12", "v5.1.0"):
            with self.assertRaisesRegex(wl.LabError, "is for Wazuh 5.0"):
                wl.scenario_settings(scenario, None, ref)
        with mock.patch.object(wl, "resolve_version", return_value="v4.14.12") as resolve:
            self.assertEqual(wl.scenario_settings({"name": "old", "wazuh": "4.14"}, None, None),
                             ("aio", "v4.14.12"))
            resolve.assert_called_once_with("4.14")
        scenario["topology"] = "distributed"
        self.assertEqual(wl.scenario_settings(scenario, None, None)[0], "distributed")
        with self.assertRaisesRegex(wl.LabError, "needs the topology distributed"):
            wl.scenario_settings(scenario, "aio", None)

    def test_versions_match_whole_numbers(self):
        self.assertTrue(wl.is_version("v5.0.0", "5"))
        self.assertTrue(wl.is_version("v5.0.0", "5.0.0"))
        self.assertFalse(wl.is_version("v4.14.1", "4.1"))

    def test_scenario_inventory_is_the_same_for_every_topology(self):
        with mock.patch.object(wl, "read_password", side_effect=lambda lab, key: key):
            for ref in ("v5.0.0", "v4.14.12"):
                for topology, other in (("aio", "wazuh"), ("distributed", "indexer-dashboard")):
                    demo = lab(topology, ref=ref, agent=True)
                    everything = wl.scenario_inventory(demo)["all"]
                    groups = {name: list(group["hosts"])
                              for name, group in everything["children"].items()}
                    manager = wl.controller(demo)["name"]
                    self.assertEqual(groups, {"wazuh_indexer": [other], "wazuh_manager": [manager],
                                              "wazuh_dashboard": [other], "wazuh_agent": ["agent"]})
                    self.assertEqual(everything["hosts"][manager]["ansible_connection"], "local")
                    self.assertIn("/keys/agent",
                                  everything["hosts"]["agent"]["ansible_ssh_private_key_file"])
                    self.assertEqual(everything["vars"]["wazuh_indexer_url"],
                                     f"https://{wl.component_ip(demo, 'indexer')}:9200")

    def test_scenario_runs_after_the_deployment(self):
        ran, failing = [], {"configure"}

        def run(lab, scenario, name):
            ran.append(name)
            if name in failing:
                raise wl.LabError("no")
            if name == "configure":
                scenario["configured"] = True
                wl.save_lab(lab)

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(wl, "LABS", Path(folder) / "labs"), \
                mock.patch.object(wl, "require_host"), mock.patch("builtins.print"), \
                mock.patch.object(wl, "host_networks", return_value=[]), \
                mock.patch.object(wl, "check_memory"), mock.patch.object(wl, "fetch_ansible"), \
                mock.patch.object(wl, "print_access"), mock.patch("sys.stderr"), \
                mock.patch.object(wl, "print_verification", return_value=0) as wazuh, \
                mock.patch.object(wl, "install_wazuh"), mock.patch.object(wl, "vagrant"), \
                mock.patch.object(wl, "machine_states", side_effect=lambda lab: {
                    m["name"]: "running" for m in lab["machines"]}), \
                mock.patch.object(wl, "run_scenario", side_effect=run):
            source = Path(folder) / "source"
            source.mkdir()
            write_scenario(source, "agent = true")
            (source / ".git").mkdir()
            (Path(folder) / "labs/demo/wazuh-ansible").mkdir(parents=True)
            self.assertEqual(wl.main(["up", "demo", "--scenario", str(source)]), 1)
            demo = wl.load_lab("demo")
            self.assertEqual([m["name"] for m in demo["machines"]], ["wazuh", "agent"])
            self.assertTrue(demo["deployed"])
            self.assertFalse(demo["scenario"]["configured"])
            copy = Path(folder) / "labs/demo/scenario"
            self.assertTrue((copy / "configure.yml").is_file())
            self.assertFalse((copy / ".git").exists())
            self.assertEqual(ran, ["configure"])

            failing.clear()
            ran.clear()
            wazuh.return_value = 1  # nor while Wazuh does not work
            self.assertEqual(wl.main(["up", "demo"]), 1)
            self.assertEqual(ran, [])
            wazuh.return_value = 0
            self.assertEqual(wl.main(["up", "demo"]), 0)
            self.assertEqual(ran, ["configure", "simulate", "verify"])
            wl.main(["up", "demo"])  # it only starts now
            self.assertEqual(len(ran), 3)
            wl.main(["up", "demo", "--redeploy"])
            self.assertEqual(ran[3:], ["configure", "simulate", "verify"])
            self.assertEqual(wl.main(["up", "demo", "--scenario", str(source)]), 1)

    def test_scenarios_are_found_by_name(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "SCENARIOS", Path(folder)), \
                mock.patch.object(wl, "LABS", Path(folder) / "labs"):
            folder = Path(folder)
            with self.assertRaisesRegex(wl.LabError, "Clone wazuh-lab-scenario"):
                wl.find_scenario("fim")
            for name in ("poc/fim", "poc/web-attacks", "blog/web-shell", "custom/fim-windows"):
                (folder / name).mkdir(parents=True)
                write_scenario(folder / name)
            for text, name in (("fim", "poc/fim"), ("poc/fim", "poc/fim"), ("web-attack", "poc/web-attacks"),
                               ("blog", "blog/web-shell"), (str(folder / "poc/fim"), "poc/fim")):
                self.assertEqual(wl.find_scenario(text), folder / name)
            with self.assertRaisesRegex(wl.LabError, "blog/web-shell, poc/web-attacks"):
                wl.find_scenario("web")
            for text in ("nothing", ""):
                with self.assertRaisesRegex(wl.LabError, "which has: .*poc/fim"):
                    wl.find_scenario(text)
            (folder / "labs/demo").mkdir(parents=True)
            (folder / "labs/demo/lab.json").write_text("{}")
            with self.assertRaisesRegex(wl.LabError, "is a lab.*--lab demo"):
                wl.find_scenario("demo")

    def test_simulate_and_verify_run_on_every_lab_that_suits(self):
        ran, failing = [], set()

        def ansible(lab, playbook, **_):
            ran.append((lab["name"], playbook.removesuffix(".yml")))
            if ran[-1] in failing:
                raise wl.LabError("no")

        def run(*arguments):
            ran.clear()
            with mock.patch("sys.stderr", new_callable=io.StringIO) as errors:
                code = wl.main(list(arguments))
            return code, errors.getvalue()

        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(wl, "LABS", Path(folder) / "labs"), \
                mock.patch.object(wl, "SCENARIOS", Path(folder) / "scenarios"), \
                mock.patch.object(wl, "read_password", return_value="secret"), \
                mock.patch.object(wl, "set_up_ansible"), mock.patch.object(wl, "ssh"), \
                mock.patch.object(wl, "ansible", side_effect=ansible), mock.patch("sys.stdout"), \
                mock.patch.object(wl, "running_machines") as running:
            source = Path(folder) / "scenarios/poc/test"
            source.mkdir(parents=True)
            write_scenario(source, "agent = true")
            for name, ref, agent in (("one", "v5.0.0", True), ("two", "v5.0.0", True),
                                     ("alone", "v5.0.0", False), ("old", "v4.14.12", True),
                                     ("off", "v5.0.0", True)):
                demo = {**lab("aio", ref=ref, agent=agent), "name": name, "deployed": True}
                (wl.LABS / name).mkdir(parents=True)
                wl.save_lab(demo)
            running.return_value = [f"wazuh-lab-{name}-{machine}" for name in ("one", "two", "alone", "old")
                                    for machine in ("wazuh", "agent")]

            self.assertIn("was not simulated", run("verify", "test")[1])
            self.assertEqual(run("simulate", "tes", "--lab", "one")[0], 0)  # the start of its name
            self.assertEqual(ran, [("one", "configure"), ("one", "simulate")])
            self.assertTrue((wl.LABS / "one/scenarios/test/verify.yml").is_file())
            self.assertEqual(run("verify", "test")[0], 0)
            self.assertEqual(ran, [("one", "verify")])

            # A failure does not stop the other labs, and a lab that failed is configured again.
            failing.add(("two", "configure"))
            code, errors = run("simulate", "test")
            self.assertEqual((code, ran), (1, [("one", "simulate"), ("two", "configure")]))
            self.assertIn("two: no", errors)
            self.assertFalse(wl.lab_scenarios(wl.load_lab("two"))["test"]["configured"])
            failing.clear()
            (source / "new.txt").write_text("")
            run("simulate", "test")
            self.assertEqual(ran, [("one", "simulate"), ("two", "configure"), ("two", "simulate")])
            self.assertTrue((wl.LABS / "two/scenarios/test/new.txt").is_file())
            self.assertFalse((wl.LABS / "one/scenarios/test/new.txt").is_file())
            self.assertEqual(len(wl.load_lab("two")["added_scenarios"]), 1)

            for name, problem in (("alone", "needs a lab created with --agent"), ("old", "is for Wazuh 5.0"),
                                  ("off", "wazuh-lab start off"), ("none", "no lab named")):
                code, errors = run("simulate", "test", "--lab", name)
                self.assertEqual((code, ran), (1, []))
                self.assertIn(problem, errors)
            running.return_value = []
            self.assertIn("No lab is running", run("simulate", "test")[1])

    def test_simulate_reads_labs_created_with_a_scenario(self):
        """Their lab.json has only `scenario`, and they do not need its folder any more."""
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "SCENARIOS", Path(folder) / "missing"), \
                mock.patch.object(wl, "running_labs") as running, mock.patch("builtins.print"), \
                mock.patch.object(wl, "run_scenario") as run:
            record = {"name": "mine", "title": "Mine", "guide": None, "source": "/gone", "configured": True}
            demo = {**lab("aio"), "deployed": True, "scenario": record}
            running.return_value = [demo]
            self.assertEqual(wl.scenario_folder(demo, record), Path(folder) / "demo/scenario")
            self.assertEqual(wl.main(["simulate", "mine"]), 0)
            self.assertEqual(wl.main(["verify", "mine"]), 0)
            self.assertEqual([call.args[2] for call in run.call_args_list], ["simulate", "verify"])

    def test_scenario_leaves_no_secrets_on_the_controller(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "LABS", Path(folder)), \
                mock.patch.object(wl, "read_password", return_value="secret"), \
                mock.patch.object(wl, "ssh") as ssh, mock.patch("builtins.print"), \
                mock.patch.object(wl, "ansible", side_effect=wl.LabError("no")) as ansible:
            demo = {**lab("aio"), "scenario": {"name": "test", "title": "Test"}}
            (Path(folder) / "demo/scenario").mkdir(parents=True)
            write_scenario(Path(folder) / "demo/scenario")
            with self.assertRaises(wl.LabError):
                wl.run_scenario(demo, demo["scenario"], "verify")
            ansible.assert_called_once_with(demo, "verify.yml", folder="scenario",
                                            inventory="../inventory/inventory.json")
            with tarfile.open(fileobj=io.BytesIO(ssh.call_args_list[0].kwargs["stdin"])) as archive:
                self.assertIn("scenario/verify.yml", archive.getnames())
                inventory = json.load(archive.extractfile("inventory/inventory.json"))
            self.assertEqual(inventory["all"]["vars"]["wazuh_indexer_password"], "secret")
            self.assertTrue(ssh.call_args_list[-1].args[2].endswith(
                "rm -rf scenario playbooks inventory keys"))

    def test_ansible_stays_only_for_a_scenario(self):
        for scenario, removed in ((None, "rm -rf /home/vagrant/wazuh-lab"),
                                  ({"title": "Test"}, "rm -rf wazuh-ansible playbooks keys")):
            with tempfile.TemporaryDirectory() as folder, mock.patch.object(wl, "ansible"), \
                    mock.patch.object(wl, "ssh") as ssh, mock.patch.object(wl, "fetch_state"), \
                    mock.patch("builtins.print"):
                playbooks = Path(folder)
                (playbooks / "roles/vars").mkdir(parents=True)
                wl.install_wazuh({**lab("aio"), "scenario": scenario}, playbooks, use_cache=False)
                self.assertTrue(ssh.call_args_list[-1].args[2].endswith(removed))

    def test_parse_states(self):
        text = "1,manager,provider-name,libvirt\n1,manager,state,shutoff\n1,,ui,info,x"
        self.assertEqual(wl.parse_states(text), {"manager": "shutoff"})


if __name__ == "__main__":
    unittest.main()
