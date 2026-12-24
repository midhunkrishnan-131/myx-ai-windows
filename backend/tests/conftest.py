"""Shared pytest setup.

Settings now require ENCRYPTION_MASTER_KEY, so tests get a fresh throwaway
Fernet key per run unless one is already set in the environment.
"""
import os

from cryptography.fernet import Fernet

os.environ.setdefault("ENCRYPTION_MASTER_KEY", Fernet.generate_key().decode())
