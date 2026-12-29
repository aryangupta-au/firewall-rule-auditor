# Rule-check catalogue

Every check the auditor runs, what triggers it, and the default severity.
Risk score = severity base (critical 90, high 70, medium 45, low 20,
info 5) plus a small exposure modifier for untrusted sources, capped at 100.

## Exposure checks (single rule)

| Category | Trigger | Severity |
|---|---|---|
| `any_any_allow` | Allow from any source to any destination | Critical if all ports/protocols, else high |
| `any_protocol` | Allow rule permits every IP protocol | High from untrusted source, else medium |
| `all_ports_open` | Allow rule opens ports 1-65535 | High from untrusted source, else medium |
| `broad_source_cidr` | Source network /8 or broader (or broad public range) | High public, medium private |
| `dangerous_port_exposed` | Database, SMB, FTP/Telnet, Redis etc. reachable from public/any source | Critical from any, high from public |
| `management_port_exposed` | SSH (22), RDP (3389) or VNC (5900) reachable from public/any source | Critical from any, medium from a named public host |
| `missing_logging` | Enabled rule with logging disabled | Medium for allow, low for deny |

Internal-only exposure (private source) is deliberately not flagged for
dangerous/management ports: an application server reaching its database on
5432 is normal design, not a finding.

## Governance and lifecycle checks

| Category | Trigger | Severity |
|---|---|---|
| `missing_owner` | Enabled rule with no accountable owner | Medium |
| `missing_justification` | Allow rule with no business justification | Low |
| `expired_rule` | Enabled rule past its expiry date | High for allow, medium for deny |
| `expiring_soon` | Expiry within 30 days of the audit date | Low |
| `no_expiry_date` | Allow rule with no expiry/review date | Low |
| `unused_rule` | No traffic hit in more than 90 days | Medium |
| `disabled_rule` | Disabled rule still in the set | Info |

## Rule-set checks (pairwise and whole-set)

| Category | Trigger | Severity |
|---|---|---|
| `shadowed_rule` | Earlier rule fully covers a later rule with the opposite action, so the later rule never matches (first-match semantics) | Critical when an allow hides a deny, else medium |
| `redundant_rule` | Earlier rule fully covers a later rule with the same action | Low |
| `conflicting_rules` | Rules partially overlap (usually port ranges) with different actions and neither contains the other | Medium |
| `missing_deny_all` | No enabled deny rule covering any-to-any | High |
| `duplicate_rule_name` | Two or more rules share a name | Low |

A narrow exception rule placed before a broad rule (for example, deny one
bad host, then allow HTTPS from anywhere) is correct firewall design and is
explicitly **not** reported as a conflict or shadow.

## Honest limits

- The dangerous-port catalogue is small and opinionated, not a threat feed.
- NAT, zones, application-ID rules, user identity and vendor-specific
  objects are out of scope; rules are modelled as 5-tuples plus governance
  metadata.
- Hit counts and last-hit data are taken from the import; the tool does not
  connect to a real firewall.
