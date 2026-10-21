"""SUSE Harvester: every virtual machine of one Harvester cluster, read through the cluster's
Kubernetes API (KubeVirt VirtualMachines and, for the running ones, VirtualMachineInstances).

Checked against the Harvester v1.9 docs, the KubeVirt v1.8.4 API reference and the Kubernetes API
docs in October 2026. Harvester 1.7 ships KubeVirt 1.6.6, with the same fields.

Options, besides the shared ones in adapters/http.py (token_env or token_file is required):
  url         the Kubernetes API at the cluster's VIP, e.g. https://192.0.2.100:6443. Use the VIP:
              it moves between nodes, a node's own address does not.
  ca_file     the cluster CA: base64-decode certificate-authority-data from
              /etc/rancher/rke2/rke2.yaml on a management node into a file
  namespaces  only VMs in these namespaces. By default all, except harvester-system, where an
              upgrade runs a helper VM.

A read-only identity: a ServiceAccount that may only get and list VMs and their instances, with a
long-lived token. Apply this with kubectl:

    apiVersion: v1
    kind: ServiceAccount
    metadata: {name: oneglass-reader, namespace: default}
    ---
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRole
    metadata: {name: oneglass-vm-reader}
    rules:
    - apiGroups: ["kubevirt.io"]
      resources: ["virtualmachines", "virtualmachineinstances"]
      verbs: ["get", "list"]
    ---
    apiVersion: rbac.authorization.k8s.io/v1
    kind: ClusterRoleBinding
    metadata: {name: oneglass-vm-reader}
    subjects: [{kind: ServiceAccount, name: oneglass-reader, namespace: default}]
    roleRef: {kind: ClusterRole, name: oneglass-vm-reader, apiGroup: rbac.authorization.k8s.io}
    ---
    apiVersion: v1
    kind: Secret
    type: kubernetes.io/service-account-token
    metadata:
      name: oneglass-reader-token
      namespace: default
      annotations: {kubernetes.io/service-account.name: oneglass-reader}

then save the token for token_file:
    kubectl -n default get secret oneglass-reader-token -o jsonpath='{.data.token}' | base64 -d

Each VM becomes a Record (templates are separate objects and never listed as VMs):
  native_id   vm:<namespace>/<name>
  name        the VM name. It is unique per namespace only: the same name in two namespaces is
              ambiguous for every other system, which then asks for an alias.
  hostnames   the configured hostname, if it is not just the VM name
  uuids       the firmware UUID its BIOS reports (KubeVirt 1.6 and later keep it stable)
  ips         the IPs of its running instance, without prefix length. They come from
              qemu-guest-agent in the VM: without it, or when stopped, there are none.
  macs        the MACs of the running instance and of the configured interfaces
  state       Harvester's status in lower case: running, stopped, starting, paused, migrating, ...
  attributes  running (true/false, the same on every VM platform), status, namespace,
              label_<key> per label, guest_cluster for a node VM of a Rancher guest cluster
"""

from __future__ import annotations

from typing import Any

from pydantic import Field, model_validator

from ..models import AttrValue, Record
from .base import Adapter, AdapterError, parse_options, register
from .http import Api, HttpOptions, dig

VMS = "/apis/kubevirt.io/v1/virtualmachines"
INSTANCES = "/apis/kubevirt.io/v1/virtualmachineinstances"
SKIPPED_NAMESPACES = {"harvester-system"}
GUEST_CLUSTER = "guestcluster.harvesterhci.io/name"


class HarvesterOptions(HttpOptions):
    namespaces: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def _token_required(self) -> HarvesterOptions:
        if self.token_env is None and self.token_file is None:
            raise ValueError("set token_env or token_file (a read-only ServiceAccount token)")
        return self


@register("harvester")
class Harvester(Adapter):
    def __init__(self, name: str, options: dict[str, Any]) -> None:
        super().__init__(name, options)
        self.settings = parse_options(name, HarvesterOptions, options)

    def fetch(self) -> list[Record]:
        with Api(self.name, self.settings) as api:
            vms = api.by_continue(VMS)
            instances = {_key(instance): instance for instance in api.by_continue(INSTANCES)}
        records = []
        for vm in vms:
            name, namespace = _key(vm)
            if not name or not namespace:
                raise AdapterError(
                    self.name, f"GET {VMS}: a VM without name or namespace; check url"
                )
            if self._skipped(namespace):
                continue
            records.append(self._record(vm, instances.get((name, namespace))))
        return records

    def _skipped(self, namespace: str) -> bool:
        if self.settings.namespaces:
            return namespace not in self.settings.namespaces
        return namespace in SKIPPED_NAMESPACES

    def _record(self, vm: dict[str, Any], instance: Any) -> Record:
        name, namespace = _key(vm)
        hostname = dig(vm, "spec.template.spec.hostname")
        uuid = dig(vm, "spec.template.spec.domain.firmware.uuid") or dig(
            instance, "spec.domain.firmware.uuid"
        )
        ips: list[str] = []
        macs: list[str] = []
        for interface in dig(instance, "status.interfaces") or []:
            for ip in interface.get("ipAddresses") or [interface.get("ipAddress")]:
                if ip and str(ip).split("/")[0] not in ips:
                    ips.append(str(ip).split("/")[0])
            if interface.get("mac"):
                macs.append(str(interface["mac"]))
        for interface in dig(vm, "spec.template.spec.domain.devices.interfaces") or []:
            if interface.get("macAddress") and interface["macAddress"] not in macs:
                macs.append(str(interface["macAddress"]))
        status = str(dig(vm, "status.printableStatus") or "Unknown")
        labels = dig(vm, "metadata.labels") or {}
        attributes: dict[str, AttrValue] = {
            "running": status == "Running",
            "status": status,
            "namespace": namespace,
        }
        for label, value in labels.items():
            attributes[f"label_{label}"] = str(value)
        if labels.get(GUEST_CLUSTER):
            attributes["guest_cluster"] = str(labels[GUEST_CLUSTER])
        return Record(
            system=self.name,
            native_id=f"vm:{namespace}/{name}",
            name=name,
            hostnames=[str(hostname)] if hostname and hostname != name else [],
            uuids=[str(uuid)] if uuid else [],
            ips=ips,
            macs=macs,
            state=status.lower(),
            attributes=attributes,
        )


def _key(item: Any) -> tuple[str, str]:
    """(name, namespace) of a VM or an instance: a VM and its instance share both."""
    return str(dig(item, "metadata.name") or ""), str(dig(item, "metadata.namespace") or "")
