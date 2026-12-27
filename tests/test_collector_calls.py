"""How many pct/qm calls the collector makes per run, against a fake host.

No Proxmox needed: `run` is replaced in both modules with a fake that answers
from canned output and counts what was asked. Run with:
    python3 -m unittest discover -s tests
"""
import importlib.util
import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))

import mdash_site as site                                   # noqa: E402

_spec = importlib.util.spec_from_file_location(
    "collector", os.path.join(ROOT, "bin", "media-dashboard.py"))
collector = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(collector)

LXC = list(range(101, 111))            # 10 containers, the first 8 running
VMS = [201, 202]


def fake_host(calls):
    resources = [{"vmid": i, "name": f"ct{i}", "type": "lxc",
                  "status": "running" if i < 109 else "stopped"} for i in LXC]
    resources += [{"vmid": i, "name": f"vm{i}", "type": "qemu", "status": "running"}
                  for i in VMS]

    def run(cmd, timeout=15):
        calls.append(cmd)
        if cmd.startswith("pvesh get /cluster/resources"):
            return json.dumps(resources)
        if cmd.startswith("pct config"):
            cid = int(cmd.split()[2])
            return (f"hostname: ct{cid}\nnet0: name=eth0,ip=10.0.0.{cid - 100}/24\n"
                    f"mp0: /srv/media,mp=/media")
        if cmd.startswith("pct exec") and "uptime" in cmd:
            return ("up 2 hours, 3 minutes\n"
                    "               total        used        free\n"
                    "Mem:            2048         512        1536\n"
                    "Swap:              0           0           0")
        if cmd.startswith("qm guest cmd"):
            return json.dumps([{"ip-addresses": [
                {"ip-address-type": "ipv4", "ip-address": "10.0.1.5"}]}])
        return ""
    return run


class CollectorCalls(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self._runs = (site.run, collector.run)
        site.run = collector.run = fake_host(self.calls)
        site._PCT_CONFIG.clear()
        collector._GUESTS = None

    def tearDown(self):
        site.run, collector.run = self._runs

    def collect(self):
        """The guest-facing part of one collector run: detection's guest list
        and storage walk, then ct_info, the topology's addresses and volumes."""
        gs = site._guests()
        site._storage(gs)
        site._SITE = {"guests": gs}
        cts = collector.ct_info()
        ips = {c["id"]: site.ct_ip(c["id"]) for c in cts}
        collector._ct_mounts()
        return cts, ips

    def count(self, prefix):
        return sum(1 for c in self.calls if c.startswith(prefix))

    def test_one_config_read_per_container(self):
        self.collect()
        self.assertEqual(self.count("pct config"), len(LXC))

    def test_one_exec_per_running_container(self):
        self.collect()
        # ct_info: one exec for uptime + memory (detection's DHCP probe is not
        # needed here, every fake container has a static address).
        self.assertEqual(self.count("pct exec"), 8)

    def test_one_agent_call_per_vm(self):
        self.collect()
        self.assertEqual(self.count("qm guest cmd"), len(VMS))

    def test_values_survive(self):
        cts, ips = self.collect()
        row = next(c for c in cts if c["id"] == 101)
        self.assertEqual(row["uptime"], "2 hours, 3 minutes")
        self.assertEqual(row["mem"], "512/2048 MiB")
        self.assertEqual(next(c for c in cts if c["id"] == 109)["mem"], "-")
        self.assertEqual(ips[101], "10.0.0.1")
        self.assertEqual(ips[201], "10.0.1.5")


if __name__ == "__main__":
    unittest.main()
