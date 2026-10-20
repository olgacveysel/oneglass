from . import demo, hetzner_cloud, hetzner_robot, icinga2  # noqa: F401  (registers them)
from .base import REGISTRY, Adapter, AdapterError, register

__all__ = ["REGISTRY", "Adapter", "AdapterError", "register"]
