# DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
"""Admin tools: a health check and a calculator. Two planted flaws."""

import os


def check_host(host: str) -> int:
    """PLANTED: command-injection-shell. `example.com; rm -rf /` runs a second command."""
    return os.system("ping -c 1 " + host)


def calculate(expression: str) -> object:
    """PLANTED: dangerous-eval. Whatever the user typed is run as Python."""
    return eval(expression)
