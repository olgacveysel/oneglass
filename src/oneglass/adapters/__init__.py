from . import demo, hetzner_cloud, hetzner_robot, icinga2, xen_orchestra  # noqa: F401
from .base import REGISTRY, Adapter, AdapterError, register

__all__ = ["REGISTRY", "Adapter", "AdapterError", "register"]
