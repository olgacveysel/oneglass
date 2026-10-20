# Test fixtures

Sample API answers for adapter tests, one folder per adapter. They are written by hand in the
shape the official API documentation describes (not captured from a real system), with made-up
names and documentation-only addresses (192.0.2.0/24, 203.0.113.0/24, 2001:db8::/32).

- `hetzner_cloud/`: Hetzner Cloud API `GET /servers`, shaped after
  https://docs.hetzner.cloud/cloud.spec.json (October 2026).
- `hetzner_robot/`: Hetzner Robot webservice `GET /server` and its error answers, shaped after
  https://robot.hetzner.com/doc/webservice/en.html (October 2026).
