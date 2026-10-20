from . import demo, hetzner_cloud  # noqa: F401  (importing registers the adapters)
from .base import REGISTRY, Adapter, AdapterError, register

__all__ = ["REGISTRY", "Adapter", "AdapterError", "register"]
