"""Onde ficam os arquivos do projeto. Lido a cada chamada, para os testes poderem trocar."""

import os
from pathlib import Path


def data_dir() -> Path:
    return Path(os.environ.get("SECOPS_DATA_DIR", "data"))


def logs_path() -> Path:
    """Arquivo JSONL que o gerador escreve e o pipeline lê."""
    return data_dir() / "logs_simulados.jsonl"


def db_path() -> Path:
    return data_dir() / "secops.db"
