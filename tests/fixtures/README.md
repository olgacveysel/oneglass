# Test fixtures

Sample API answers for adapter tests, one folder per adapter. They are written by hand in the
shape the official API documentation describes (not captured from a real system), with made-up
names and documentation-only addresses (192.0.2.0/24, 203.0.113.0/24, 2001:db8::/32).

- `hetzner_cloud/`: Hetzner Cloud API `GET /servers`, shaped after
  https://docs.hetzner.cloud/cloud.spec.json (October 2026).
- `hetzner_robot/`: Hetzner Robot webservice `GET /server` and its error answers, shaped after
  https://robot.hetzner.com/doc/webservice/en.html (October 2026).
- `xen_orchestra/`: Xen Orchestra REST API (`/rest/v0/servers`, `pools`, `vms`, `vifs` with
  `fields=`), shaped after https://docs.xen-orchestra.com/automation/restapi and the OpenAPI
  examples in the Xen Orchestra source (October 2026; the public docs show no full VM schema).
- `harvester/`: Kubernetes API of a Harvester cluster (KubeVirt `virtualmachines` and
  `virtualmachineinstances` lists, Status errors), shaped after the KubeVirt v1.8.4 API reference,
  Harvester's v1.9 VM samples and the Kubernetes API docs (October 2026).
- `prometheus/`: Prometheus HTTP API `GET /api/v1/query` answers for `up{job=...}` and its error
  envelope, shaped after https://prometheus.io/docs/prometheus/latest/querying/api/ (October 2026).
- `wazuh/`: Wazuh server API (`POST /security/user/authenticate`, `GET /agents` pages, a partial
  answer, error bodies), shaped after the Wazuh 4.14 documentation and its OpenAPI spec (October
  2026).
- `itop/`: iTop REST/JSON API (`core/get` answers for VirtualMachine and Server, `objects: null`,
  error codes in the body), shaped after
  https://www.itophub.io/wiki/page?id=latest:advancedtopics:rest_json and the iTop 3.3.0 source
  (October 2026).
- `icinga2/`: Icinga 2 REST API `GET /v1/objects/hosts` and its error answers, shaped after
  https://icinga.com/docs/icinga-2/latest/doc/12-icinga2-api/ and the v2.16.5 source (October
  2026). Numbers are floats, as Icinga sends them.
- `manual/`: a hand-written machines file for the `manual` adapter (the format is Oneglass's own).
- `atlassian_assets/`: Atlassian Assets on Jira Cloud (`GET /rest/servicedeskapi/assets/workspace`,
  `POST /object/aql` pages with `objectTypeAttributes`, an error body), shaped after the Assets
  REST API OpenAPI spec (https://dac-static.atlassian.com/cloud/assets/swagger.v3.json) and the
  JSM Cloud REST docs (October 2026). `isLast` comes as a string on one page, as in Atlassian's
  own example.
- `netbox/`: NetBox REST API (`virtualization/virtual-machines` in two pages whose `next` link
  points at another host, `dcim/devices` with an unnamed device, `ipam/ip-addresses` with
  `assigned_object`, a 403), shaped after NetBox's docs, serializers and release notes up to
  v4.7.4 (November 2026).
- `zabbix/`: Zabbix JSON-RPC API `host.get` with interfaces, inventory, host groups and tags, and
  its error envelope, shaped after https://www.zabbix.com/documentation/7.0/en/manual/api
  (November 2026; the docs give no combined example, so it is put together from the object pages).
- `proxmox/`: Proxmox VE API (`cluster/resources?type=vm`, guest configs, guest agent
  `network-get-interfaces` and its errors, container `interfaces` in the Proxmox VE 8 shape,
  `cluster/status`), shaped after the API viewer, the wiki and the Proxmox sources (November 2026).
- `patchmon/`: PatchMon integration API `GET /api/v1/api/hosts?include=stats`, shaped after the
  v2.1.8 source (handler/api_hosts.go, store/host_status.go) and its integration API guide
  (November 2026): RFC 3339 times without milliseconds, empty strings rather than null.
- `vcenter/`: vCenter REST API (`/api/session`, `/api/vcenter/cluster`, `host`, `vm`, a VM's
  details, `guest/identity` and `guest/networking/interfaces`, and error bodies), shaped after the
  vSphere Automation API reference for 8.0 U3 and 9.0 (November 2026); the BIOS UUID pair follows
  Microsoft's published VMX/Windows example.
