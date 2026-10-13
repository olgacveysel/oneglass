from . import demo  # noqa: F401  (importing registers the demo adapters)
from .base import REGISTRY, Adapter, register

__all__ = ["REGISTRY", "Adapter", "register"]
