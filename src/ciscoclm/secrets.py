"""The error of a server that refuses a password. The passwords and keys themselves are set on the config page
and kept in the database (store.secret): never in a file, nor in the environment.
"""

from __future__ import annotations


class SecretRefused(Exception):
    """A server refused a password. Every refused attempt counts toward the
    account's lockout, so it is not sent again in the same run (engine.py)."""
