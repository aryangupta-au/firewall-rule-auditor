import unittest

from firewall_auditor.services import parser
from firewall_auditor.services.platform import AuditPlatform
from tests.helpers import TODAY

CSV_SAMPLE = """name,position,direction,action,protocol,src,dst,port,logging,owner,justification,expiry
Allow HTTPS,10,inbound,permit,tcp,any,10.0.1.10,443,yes,Web team,Public site,2027-12-31
Deny scanner,20,in,drop,tcp,192.0.2.66,10.0.1.10,80,true,SecOps,Block scanner,2027-06-30
Bad CIDR rule,30,inbound,allow,tcp,999.0.0.1/24,10.0.1.10,443,yes,Web team,Broken,2027-12-31
Allow HTTPS,40,inbound,allow,tcp,any,10.0.1.11,443,yes,Web team,Duplicate name,2027-12-31
"""

JSON_SAMPLE = """{"rules": [
  {"name": "Allow DNS", "action": "allow", "protocol": "udp",
   "source": "10.0.0.0/16", "destination": "10.0.0.53", "port": 53,
   "owner": "Network team", "justification": "DNS", "expiry_date": "2027-12-31"},
  {"name": "Missing fields", "action": "allow"}
]}"""


class ParserTests(unittest.TestCase):
    def test_aliases_and_value_normalisation(self):
        rules = parser.row_to_rules(
            {"rule_name": "Web", "decision": "permit", "proto": "tcp",
             "src": "any", "dst": "10.0.1.10", "dport": "443", "log": "yes"}
        )
        self.assertEqual(rules[0].action.value, "allow")
        self.assertEqual(rules[0].dest_cidr, "10.0.1.10/32")
        self.assertEqual(rules[0].port_start, 443)
        self.assertTrue(rules[0].logging)

    def test_port_list_expands_to_multiple_rules(self):
        rules = parser.row_to_rules(
            {"name": "Web ports", "action": "allow", "source": "any",
             "destination": "10.0.1.10", "ports": "80,443"}
        )
        self.assertEqual(len(rules), 2)
        self.assertEqual([r.port_start for r in rules], [80, 443])
        self.assertNotEqual(rules[0].name, rules[1].name)

    def test_missing_required_field_raises(self):
        with self.assertRaises(ValueError):
            parser.row_to_rules({"name": "X", "action": "allow"})

    def test_invalid_action_raises(self):
        with self.assertRaises(ValueError):
            parser.row_to_rules(
                {"name": "X", "action": "maybe", "source": "any",
                 "destination": "10.0.0.1"}
            )

    def test_icmp_rule_has_no_ports(self):
        rules = parser.row_to_rules(
            {"name": "Ping", "action": "allow", "protocol": "icmp",
             "source": "10.0.0.0/24", "destination": "10.0.1.0/24"}
        )
        self.assertIsNone(rules[0].port_start)
        self.assertEqual(rules[0].ports_label, "n/a (icmp)")

    def test_parse_bool(self):
        self.assertTrue(parser.parse_bool("yes"))
        self.assertFalse(parser.parse_bool("disabled"))
        self.assertTrue(parser.parse_bool(None, default=True))
        with self.assertRaises(ValueError):
            parser.parse_bool("perhaps")

    def test_parse_csv_and_json(self):
        self.assertEqual(len(parser.parse_csv_text(CSV_SAMPLE)), 4)
        self.assertEqual(len(parser.parse_json_text(JSON_SAMPLE)), 2)
        self.assertEqual(len(parser.parse_json_text("[]")), 0)

    def test_invalid_json_raises(self):
        with self.assertRaises(ValueError):
            parser.parse_json_text("{not json")
        with self.assertRaises(ValueError):
            parser.parse_import("x", "xml")


class ImporterTests(unittest.TestCase):
    def setUp(self):
        self.platform = AuditPlatform(":memory:")

    def test_csv_import_quarantines_bad_rows(self):
        result = self.platform.import_text(CSV_SAMPLE, "csv", actor="tester")
        self.assertEqual(result.imported, 2)
        self.assertEqual(len(result.quarantined), 2)
        reasons = " ".join(row.reason for row in result.quarantined)
        self.assertIn("invalid network", reasons)
        self.assertIn("duplicate rule name", reasons)
        self.assertEqual(len(self.platform.list_rules()), 2)
        self.assertEqual(len(self.platform.repo.list_quarantine()), 2)

    def test_json_import(self):
        result = self.platform.import_text(JSON_SAMPLE, "json")
        self.assertEqual(result.imported, 1)
        self.assertEqual(len(result.quarantined), 1)
        self.assertIn("missing required field", result.quarantined[0].reason)

    def test_reimport_same_names_quarantined(self):
        self.platform.import_text(JSON_SAMPLE, "json")
        again = self.platform.import_text(JSON_SAMPLE, "json")
        self.assertEqual(again.imported, 0)

    def test_import_records_audit_entry(self):
        self.platform.import_text(JSON_SAMPLE, "json", actor="tester")
        actions = [entry["action"] for entry in self.platform.repo.list_audit()]
        self.assertIn("rules.imported", actions)


if __name__ == "__main__":
    unittest.main()
