-- Synthetic sample rules for the PostgreSQL schema.
-- Fictional teaching data only: public addresses use RFC 5737 documentation
-- ranges, internal addresses use RFC 1918 space. The full 22-rule demo set
-- is seeded by the application (services/seed.py); this file shows the SQL
-- shape with a representative subset.

INSERT INTO firewall_rules
    (name, position, direction, action, protocol, source_cidr, dest_cidr,
     port_start, port_end, logging, enabled, owner, justification, expiry_date,
     hit_count, last_hit_days_ago)
VALUES
    ('Allow HTTPS to public website', 10, 'inbound', 'allow', 'tcp',
     '0.0.0.0/0', '10.0.1.10/32', 443, 443, TRUE, TRUE,
     'Web platform team', 'Public website (CHG-1001)', CURRENT_DATE + 365, 152340, 0),
    ('Allow RDP to finance server', 50, 'inbound', 'allow', 'tcp',
     '0.0.0.0/0', '10.0.2.15/32', 3389, 3389, TRUE, TRUE,
     'Finance IT', 'Vendor support access', CURRENT_DATE + 180, 96, 5),
    ('TEMP allow all for troubleshooting', 900, 'inbound', 'allow', 'any',
     '0.0.0.0/0', '0.0.0.0/0', NULL, NULL, FALSE, TRUE,
     '', '', NULL, 99999, 0),
    ('Deny all inbound', 1000, 'inbound', 'deny', 'any',
     '0.0.0.0/0', '0.0.0.0/0', NULL, NULL, TRUE, TRUE,
     'Network team', 'Default deny posture', CURRENT_DATE + 365, 0, NULL)
ON CONFLICT DO NOTHING;
