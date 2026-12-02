# DELIBERATELY INSECURE. Part of fixladder's demo app. Never deploy or copy this code.
"""Settings. One planted flaw: a cloud key written into the code.

The key is AWS's own published documentation example. It has never been a real key and
grants nothing; it is used here because it has exactly the shape of a real one.
"""

# PLANTED: a hardcoded credential. Found by the secrets check, not by Semgrep.
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"
BACKUP_BUCKET = "notes-backup-demo"
