import importlib.util
import ipaddress
import sys
import unittest
from importlib.machinery import SourceFileLoader
from pathlib import Path

sys.dont_write_bytecode = True
SCRIPT = str(Path(__file__).resolve().parent.parent / "wazuh-lab")
spec = importlib.util.spec_from_loader("wazuh_lab", SourceFileLoader("wazuh_lab", SCRIPT))
wl = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wl)

NET = ipaddress.ip_network("10.77.1.0/24")


def lab(topology, memory=()):
    return wl.build_lab("demo", topology, NET, "box", "v5.0.0", memory)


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

    def test_parse_states(self):
        text = "1,manager,provider-name,libvirt\n1,manager,state,shutoff\n1,,ui,info,x"
        self.assertEqual(wl.parse_states(text), {"manager": "shutoff"})


if __name__ == "__main__":
    unittest.main()
