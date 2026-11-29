# Importing an adapter module registers its adapter.
from . import (  # noqa: F401
    atlassian_assets,
    backup_file,
    demo,
    harvester,
    hetzner_cloud,
    hetzner_robot,
    icinga2,
    itop,
    manual,
    netbox,
    patchmon,
    prometheus,
    proxmox,
    vcenter,
    wazuh,
    xen_orchestra,
    zabbix,
)
from .base import REGISTRY, Adapter, AdapterError, register

__all__ = ["REGISTRY", "Adapter", "AdapterError", "register"]
