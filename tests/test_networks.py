import unittest

from firewall_auditor.domain import networks


class ParseNetworkTests(unittest.TestCase):
    def test_any_alias(self):
        self.assertEqual(str(networks.parse_network("any")), "0.0.0.0/0")
        self.assertEqual(str(networks.parse_network("*")), "0.0.0.0/0")

    def test_bare_ip_becomes_host_route(self):
        self.assertEqual(str(networks.parse_network("10.0.1.10")), "10.0.1.10/32")

    def test_host_bits_are_normalised(self):
        self.assertEqual(str(networks.parse_network("10.0.1.10/24")), "10.0.1.0/24")

    def test_ipv6(self):
        self.assertEqual(str(networks.parse_network("2001:db8::1")), "2001:db8::1/128")

    def test_invalid_network_raises(self):
        with self.assertRaises(ValueError):
            networks.parse_network("999.0.0.1/24")
        with self.assertRaises(ValueError):
            networks.parse_network("not-a-network")
        with self.assertRaises(ValueError):
            networks.parse_network("")


class ContainmentTests(unittest.TestCase):
    def test_contains(self):
        outer = networks.parse_network("10.0.0.0/8")
        inner = networks.parse_network("10.1.2.0/24")
        self.assertTrue(networks.network_contains(outer, inner))
        self.assertFalse(networks.network_contains(inner, outer))

    def test_any_contains_everything_ipv4(self):
        any_net = networks.parse_network("any")
        self.assertTrue(
            networks.network_contains(any_net, networks.parse_network("203.0.113.0/24"))
        )

    def test_cross_version_never_contains_or_overlaps(self):
        v4 = networks.parse_network("10.0.0.0/8")
        v6 = networks.parse_network("fd00::/8")
        self.assertFalse(networks.network_contains(v4, v6))
        self.assertFalse(networks.networks_overlap(v4, v6))

    def test_overlap(self):
        a = networks.parse_network("10.0.0.0/16")
        b = networks.parse_network("10.0.1.0/24")
        c = networks.parse_network("10.1.0.0/16")
        self.assertTrue(networks.networks_overlap(a, b))
        self.assertFalse(networks.networks_overlap(a, c))


class ExposureTests(unittest.TestCase):
    def test_any_exposure(self):
        self.assertEqual(networks.exposure(networks.parse_network("any")), "any")

    def test_private_exposure(self):
        self.assertEqual(networks.exposure(networks.parse_network("192.168.1.0/24")), "private")
        self.assertEqual(networks.exposure(networks.parse_network("172.16.5.0/24")), "private")
        self.assertEqual(networks.exposure(networks.parse_network("fd00::/64")), "private")

    def test_documentation_ranges_treated_as_public(self):
        # Sample data uses RFC 5737 ranges as public examples.
        self.assertEqual(networks.exposure(networks.parse_network("203.0.113.0/24")), "public")
        self.assertEqual(networks.exposure(networks.parse_network("198.51.100.7/32")), "public")

    def test_mixed_exposure(self):
        self.assertEqual(networks.exposure(networks.parse_network("0.0.0.0/1")), "mixed")

    def test_breadth_buckets(self):
        self.assertEqual(networks.cidr_breadth(networks.parse_network("any")), "any")
        self.assertEqual(networks.cidr_breadth(networks.parse_network("45.0.0.0/8")), "very_broad")
        self.assertEqual(networks.cidr_breadth(networks.parse_network("45.1.0.0/12")), "broad")
        self.assertEqual(networks.cidr_breadth(networks.parse_network("10.0.1.0/24")), "narrow")
        self.assertEqual(networks.cidr_breadth(networks.parse_network("10.0.1.10/32")), "host")

    def test_address_count(self):
        self.assertEqual(networks.address_count(networks.parse_network("10.0.1.0/24")), 256)


class PortSpecTests(unittest.TestCase):
    def test_any_ports(self):
        self.assertEqual(networks.parse_port_spec("any"), [(1, 65535)])
        self.assertEqual(networks.parse_port_spec(None), [(1, 65535)])

    def test_single_and_range(self):
        self.assertEqual(networks.parse_port_spec("443"), [(443, 443)])
        self.assertEqual(networks.parse_port_spec("8000-8100"), [(8000, 8100)])
        self.assertEqual(networks.parse_port_spec(22), [(22, 22)])

    def test_comma_list(self):
        self.assertEqual(
            networks.parse_port_spec("22,80,443"), [(22, 22), (80, 80), (443, 443)]
        )

    def test_invalid_ports_raise(self):
        for spec in ("0", "65536", "9000-8000", "https", "-5"):
            with self.assertRaises(ValueError, msg=spec):
                networks.parse_port_spec(spec)

    def test_port_overlap_and_contains(self):
        self.assertTrue(networks.ports_overlap(8000, 8100, 8050, 8200))
        self.assertFalse(networks.ports_overlap(80, 80, 443, 443))
        self.assertTrue(networks.port_range_contains(1, 65535, 443, 443))
        self.assertFalse(networks.port_range_contains(8000, 8100, 8050, 8200))

    def test_format_port_range(self):
        self.assertEqual(networks.format_port_range(1, 65535), "any")
        self.assertEqual(networks.format_port_range(443, 443), "443")
        self.assertEqual(networks.format_port_range(8000, 8100), "8000-8100")
        self.assertEqual(networks.format_port_range(None, None), "any")


if __name__ == "__main__":
    unittest.main()
