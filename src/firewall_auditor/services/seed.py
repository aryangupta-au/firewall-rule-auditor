"""Synthetic demo rule set.

Every rule below is fictional teaching data. Public addresses use the
RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24) and internal addresses use RFC 1918 space. The set is
designed so a first audit demonstrates each finding category: any-any,
shadowed deny-all, exposed management/database ports, broad sources,
expired/unused rules, redundancy, conflicts and governance gaps — alongside
a few clean, well-owned rules for contrast.
"""

from __future__ import annotations

from datetime import date, timedelta

from firewall_auditor.domain.models import FirewallRule


def sample_rules(today: date) -> list[FirewallRule]:
    """Build the synthetic rule set relative to ``today`` for stable demos."""
    in_180 = today + timedelta(days=180)
    in_365 = today + timedelta(days=365)
    in_10 = today + timedelta(days=10)
    ago_30 = today - timedelta(days=30)
    rows = [
        # Clean, well-owned rules first.
        dict(name="Allow HTTPS to public website", position=10, direction="inbound",
             action="allow", protocol="tcp", source_cidr="any",
             dest_cidr="10.0.1.10/32", port_start=443, port_end=443, logging=True,
             owner="Web platform team", justification="Public website (CHG-1001)",
             expiry_date=in_365, hit_count=152340, last_hit_days_ago=0),
        dict(name="Allow HTTP to public website", position=20, direction="inbound",
             action="allow", protocol="tcp", source_cidr="any",
             dest_cidr="10.0.1.10/32", port_start=80, port_end=80, logging=True,
             owner="Web platform team", justification="Redirect to HTTPS (CHG-1001)",
             expiry_date=in_365, hit_count=40210, last_hit_days_ago=0),
        # Shadowed: the broad HTTP allow above already matches this deny.
        dict(name="Deny known scanner to website", position=30, direction="inbound",
             action="deny", protocol="tcp", source_cidr="192.0.2.66/32",
             dest_cidr="10.0.1.10/32", port_start=80, port_end=80, logging=True,
             owner="Security operations", justification="Block abusive scanner",
             expiry_date=in_180, hit_count=0, last_hit_days_ago=None),
        # Exposed management ports.
        dict(name="Allow SSH to jump host (legacy)", position=40, direction="inbound",
             action="allow", protocol="tcp", source_cidr="any",
             dest_cidr="10.0.1.20/32", port_start=22, port_end=22, logging=False,
             owner="", justification="", expiry_date=None,
             hit_count=812, last_hit_days_ago=2),
        dict(name="Allow RDP to finance server", position=50, direction="inbound",
             action="allow", protocol="tcp", source_cidr="any",
             dest_cidr="10.0.2.15/32", port_start=3389, port_end=3389, logging=True,
             owner="Finance IT", justification="Vendor support access",
             expiry_date=in_180, hit_count=96, last_hit_days_ago=5),
        # Dangerous service ports from untrusted space.
        dict(name="Allow SMB from partner range", position=60, direction="inbound",
             action="allow", protocol="tcp", source_cidr="45.0.0.0/8",
             dest_cidr="10.0.3.0/24", port_start=445, port_end=445, logging=True,
             owner="Infrastructure", justification="Partner file share",
             expiry_date=in_180, hit_count=1204, last_hit_days_ago=1),
        dict(name="Allow MySQL from analytics vendor", position=70, direction="inbound",
             action="allow", protocol="tcp", source_cidr="198.51.100.0/24",
             dest_cidr="10.0.4.10/32", port_start=3306, port_end=3306, logging=True,
             owner="Data team", justification="Vendor reporting extract",
             expiry_date=in_180, hit_count=44, last_hit_days_ago=3),
        dict(name="Allow Telnet to network device", position=80, direction="inbound",
             action="allow", protocol="tcp", source_cidr="203.0.113.9/32",
             dest_cidr="10.0.0.1/32", port_start=23, port_end=23, logging=True,
             owner="Network team", justification="Legacy device management",
             expiry_date=in_180, hit_count=12, last_hit_days_ago=14),
        # Lifecycle problems: expired, expiring soon, unused.
        dict(name="Temporary vendor portal access", position=90, direction="inbound",
             action="allow", protocol="tcp", source_cidr="203.0.113.50/32",
             dest_cidr="10.0.5.20/32", port_start=8443, port_end=8443, logging=True,
             owner="Projects", justification="Migration project (temporary)",
             expiry_date=ago_30, hit_count=0, last_hit_days_ago=200),
        dict(name="Partner API access", position=100, direction="inbound",
             action="allow", protocol="tcp", source_cidr="198.51.100.77/32",
             dest_cidr="10.0.5.30/32", port_start=8080, port_end=8080, logging=True,
             owner="Integrations", justification="Partner API integration",
             expiry_date=in_10, hit_count=2310, last_hit_days_ago=0),
        dict(name="Legacy mail relay", position=110, direction="inbound",
             action="allow", protocol="tcp", source_cidr="10.0.6.0/24",
             dest_cidr="10.0.6.10/32", port_start=25, port_end=25, logging=True,
             owner="Infrastructure", justification="Legacy mail relay",
             expiry_date=None, hit_count=0, last_hit_days_ago=365),
        # Redundant pair (identical DNS rules).
        dict(name="Allow DNS to internal resolver", position=120, direction="outbound",
             action="allow", protocol="udp", source_cidr="10.0.0.0/16",
             dest_cidr="10.0.0.53/32", port_start=53, port_end=53, logging=True,
             owner="Network team", justification="Internal DNS resolution",
             expiry_date=in_365, hit_count=88231, last_hit_days_ago=0),
        dict(name="Allow DNS to internal resolver (copy)", position=130,
             direction="outbound", action="allow", protocol="udp",
             source_cidr="10.0.0.0/16", dest_cidr="10.0.0.53/32",
             port_start=53, port_end=53, logging=True, owner="Network team",
             justification="Internal DNS resolution", expiry_date=in_365,
             hit_count=0, last_hit_days_ago=None),
        # Conflicting partial port overlap.
        dict(name="Allow app tier to reporting service", position=140,
             direction="inbound", action="allow", protocol="tcp",
             source_cidr="10.0.4.0/24", dest_cidr="10.0.5.10/32",
             port_start=8000, port_end=8100, logging=True, owner="App team",
             justification="Reporting service range", expiry_date=in_365,
             hit_count=512, last_hit_days_ago=1),
        dict(name="Deny app tier to legacy reporting ports", position=150,
             direction="inbound", action="deny", protocol="tcp",
             source_cidr="10.0.4.0/24", dest_cidr="10.0.5.10/32",
             port_start=8050, port_end=8200, logging=True, owner="App team",
             justification="Retire legacy reporting ports", expiry_date=in_365,
             hit_count=3, last_hit_days_ago=9),
        # Clean outbound and internal rules.
        dict(name="Allow outbound HTTPS via proxy", position=160, direction="outbound",
             action="allow", protocol="tcp", source_cidr="10.0.0.0/16",
             dest_cidr="10.0.0.80/32", port_start=443, port_end=443, logging=True,
             owner="Network team", justification="Web proxy egress",
             expiry_date=in_365, hit_count=99120, last_hit_days_ago=0),
        dict(name="Allow app to database (internal)", position=170, direction="inbound",
             action="allow", protocol="tcp", source_cidr="10.0.4.20/32",
             dest_cidr="10.0.4.10/32", port_start=5432, port_end=5432, logging=True,
             owner="App team", justification="Application database access",
             expiry_date=in_365, hit_count=45012, last_hit_days_ago=0),
        dict(name="Allow ICMP to DMZ for monitoring", position=180, direction="inbound",
             action="allow", protocol="icmp", source_cidr="10.0.9.0/24",
             dest_cidr="10.0.1.0/24", logging=True, owner="Monitoring",
             justification="Availability monitoring", expiry_date=in_365,
             hit_count=7200, last_hit_days_ago=0),
        # Disabled leftover.
        dict(name="Old FTP rule (disabled)", position=190, direction="inbound",
             action="allow", protocol="tcp", source_cidr="10.0.7.0/24",
             dest_cidr="10.0.7.10/32", port_start=21, port_end=21, logging=True,
             enabled=False, owner="Infrastructure", justification="Retired FTP",
             expiry_date=in_180, hit_count=0, last_hit_days_ago=400),
        # The classic temporary any-any, left in place before the deny-all.
        dict(name="TEMP allow all for troubleshooting", position=900,
             direction="inbound", action="allow", protocol="any",
             source_cidr="any", dest_cidr="any", logging=False, owner="",
             justification="", expiry_date=None, hit_count=99999,
             last_hit_days_ago=0),
        dict(name="Deny all inbound", position=1000, direction="inbound",
             action="deny", protocol="any", source_cidr="any", dest_cidr="any",
             logging=True, owner="Network team",
             justification="Default deny posture", expiry_date=in_365,
             hit_count=0, last_hit_days_ago=None),
        dict(name="Deny all outbound", position=1010, direction="outbound",
             action="deny", protocol="any", source_cidr="any", dest_cidr="any",
             logging=True, owner="Network team",
             justification="Default deny posture", expiry_date=in_365,
             hit_count=0, last_hit_days_ago=None),
    ]
    return [FirewallRule(**row) for row in rows]
