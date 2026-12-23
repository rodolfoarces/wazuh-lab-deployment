import hashlib
import importlib.util
import io
import ipaddress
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


def lab(topology, memory=(), ref="v5.0.0"):
    return wl.build_lab("demo", topology, NET, "box", ref, memory)


class LabTest(unittest.TestCase):
    def test_aio_runs_every_component_on_one_machine(self):
        ips = {wl.component_ip(lab("aio"), c) for c in wl.COMPONENT_GROUPS}
        self.assertEqual(ips, {"10.77.1.10"})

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
            with tarfile.open(fileobj=io.BytesIO(wl.pack(demo, playbooks))) as archive:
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
            ansible.assert_called_once_with(demo, "wazuh-aio.yml")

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

    def test_parse_states(self):
        text = "1,manager,provider-name,libvirt\n1,manager,state,shutoff\n1,,ui,info,x"
        self.assertEqual(wl.parse_states(text), {"manager": "shutoff"})


if __name__ == "__main__":
    unittest.main()
