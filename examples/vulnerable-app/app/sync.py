# DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
"""Backup upload. One planted flaw."""

import requests

BACKUP_URL = "https://backup.example.com/upload"


def upload_backup(data: bytes) -> int:
    """PLANTED: requests-verify-disabled. Anyone on the network path can read the backup."""
    resp = requests.post(BACKUP_URL, data=data, verify=False, timeout=30)
    return resp.status_code
