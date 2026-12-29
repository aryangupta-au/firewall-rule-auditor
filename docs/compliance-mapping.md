# Illustrative compliance mapping

Finding categories are mapped at a high level to ACSC Essential Eight
strategies and NIST CSF 2.0 functions. This is a learning aid that shows how
firewall hygiene supports broader security frameworks — it is **not** a
compliance audit, assessment or certification, and the mapping is
deliberately coarse.

| Theme | Example categories | Essential Eight | NIST CSF 2.0 |
|---|---|---|---|
| Network segmentation | any-any, any-protocol, all-ports, broad source | Restrict administrative privileges | PR.AC, PR.PS |
| Attack surface reduction | dangerous port exposed | Patch applications / operating systems | PR.AC, ID.RA |
| Administrative access | management port exposed | Restrict administrative privileges, MFA | PR.AC, PR.AT |
| Logging and monitoring | missing logging | — | DE.CM, PR.PS |
| Governance and accountability | missing owner / justification | — | GV.OC, GV.RR, GV.PO |
| Rule lifecycle management | expired, expiring, unused, disabled, no expiry | — | PR.PS, ID.AM |
| Rule ordering and effectiveness | shadowed, conflicting | — | PR.AC, DE.CM |
| Default-deny posture | missing deny-all | Restrict administrative privileges | PR.AC |

The live mapping is served by `GET /api/compliance` and included in the
HTML/JSON reports. The source of truth is
`src/firewall_auditor/domain/compliance.py`.
