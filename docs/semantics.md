# observed/1 semantics dictionary (M1)
- admin_status: configured administrative state. oper_status: observed operational state.
  Never conflated; oper-down is not drift by itself.
- name: canonical interface name; raw_name: exactly as device printed. Lossless.
- mode: access|trunk|routed as observed; vlans: trunk set string "10,20-21",
  access single, [] when none. Native/PVID semantics are vendor-raw until M2
  qualification; do not infer native VLAN from trunk set.
- mtu_effective: effective observed MTU (not configured intent).
- ips[].kind: static|hsrp-vip|vrrp-vip|dhcp|link-local. Virtual kinds are
  operational, never intended state downstream.
- serial: null + serial_observability=unknown when absent; never invented.
  mgmt_ip is an attribute, never identity. Duplicate serial = quarantine.
- sections[].state: observed|failed|truncated|unsupported. Unsupported
  (adapter cannot) != failed (tried, errored) != unknown field.
- completeness false = partial valid result; missing != deleted downstream.
- tier fixture|lab|device-unverified|device-verified; consumer never upgrades.
- identity_trust unverified-tofu is never trusted; human confirm required.
- evidence_only arp/mac/routes: evidence only, never intended state.
- timestamps: per-section UTC collector clock; device clock labelled if present.
