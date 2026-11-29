import os
from pathlib import Path


def data_dir() -> Path:
    return Path(os.environ.get("SECOPS_DATA_DIR", "data"))


def logs_path() -> Path:
    return data_dir() / "logs_simulados.jsonl"


def db_path() -> Path:
    return data_dir() / "secops.db"
