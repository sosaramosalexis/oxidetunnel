# OxideTunnel roadmap

## Next: destination policy / ACLs (hardening milestone 2 — queued)

Implemented in v0.4.0: dashboard hardening (milestone 1), immediate revocation and optional
device key expiry (milestone 3), and signed releases/updates (milestone 4). Destination policy
is intentionally **not** part of v0.4.0 and is the next milestone.

### Goal

Give the exit operator control over where devices may connect, without changing the client
setup flow, and surface the active policy in the dashboard.

### Proposed behavior

- **Rules:** global and per-device allow/deny rules matched on destination host/domain,
  IP/CIDR, and/or port. Per-device rules take precedence over global rules; explicit deny wins
  over allow at the same scope. A clear default policy (for example allow unless denied, or
  deny unless allowed) will be selected before shipping.
- **Resolve, then validate every address:** hostnames are resolved by the exit and every
  resolved IP is checked against the policies immediately before outbound connect, so a
  DNS answer cannot bypass a CIDR rule. Reject connections when any resolved address is
  disallowed or when resolution fails.
- **Safe defaults:** deny link-local and cloud metadata ranges (`169.254.0.0/16`,
  `fe80::/10`, `fd00:ec2::254`, etc.) by default. Loopback and private/LAN ranges are
  blocked by default too unless explicitly allowed by policy.
- **Dashboard:** show the effective policy, per-device overrides, and recent blocked
  destination events; allow editing rules with validation and audit-friendly activity entries.
- **Persistence:** store policy alongside device configuration with restrictive permissions,
  preserve it across updates, and expose it on loopback only (as with the rest of the
  dashboard).
- **Tests:** rule matching/precedence, DNS resolving to mixed allowed/blocked IPs, IPv4/IPv6
  normalization, metadata/link-local defaults, and persistence round-trips.

### Status

Queued — no ACL/policy code is present in v0.4.0 yet.
