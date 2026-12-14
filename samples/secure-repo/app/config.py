"""Application configuration: secrets come from the environment / Key Vault."""
import os

DEBUG = False
DATABASE_PATH = os.environ.get("DATABASE_PATH", "app.db")
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "")
DB_PASSWORD = os.environ.get("DB_PASSWORD", "")
