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
    if "roms_dir" in cfg and "romm_dir" in cfg:
        if Path(cfg["roms_dir"]).is_dir() and Path(cfg["romm_dir"]).is_dir():
            return cfg

    print("Configuração pendente: informe os diretórios.")
    cfg["roms_dir"] = input(
        f"Pasta de entrada (ROMs) [{cfg.get('roms_dir', '')}]: "
    ).strip() or cfg.get("roms_dir", "")
    cfg["romm_dir"] = input(
        f"Pasta do RomM [{cfg.get('romm_dir', '')}]: "
    ).strip() or cfg.get("romm_dir", "")
    save(cfg)
    return cfg