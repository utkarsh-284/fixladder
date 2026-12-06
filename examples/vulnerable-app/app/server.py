# DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
"""Starts the notes service. One planted flaw."""

from flask import Flask

app = Flask(__name__)


def main() -> None:
    """PLANTED: hardcoded-bind-all-interfaces. Reachable from every network, not just here."""
    app.run(host="0.0.0.0", port=8080)
