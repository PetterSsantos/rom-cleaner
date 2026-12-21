"""CARREGA/SALVA OS PATHS INFORMADOS"""

from __future__ import annotations

import json 
from pathlib import Path

CONFIG_FILE = Path(__file__).parent / "config.json"

def load() -> dict:
    if not CONFIG_FILE.exists():
        return {}
    return json.loads(CONFIG_FILE.read_text(encoding="utf-8"))

def save(cfg: dict) -> None:
    CONFIG_FILE.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")

def ensure_paths() -> dict:
    cfg = load()
    if "roms_dir" in cfg and "room_dir" in cfg:
        return cfg

    print("Primeira execução: informe os diretórios.")
    cfg["roms_dir"] = input("Pasta de entrada (ROMs baixadas): ").strip()
    cfg["room_dir"] = input("Pasta do RomM (destino): ").strip()
    save(cfg)
    return cfg