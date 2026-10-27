"""The web view: oneglass serve. HTML pages rendered on the server (htmx only spares reloads),
with a check in the background every few minutes and a Check now button."""

from .app import create_app
from .checker import Checker, Snapshot

__all__ = ["Checker", "Snapshot", "create_app"]
