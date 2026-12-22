"MOVE ROMs aprovadas para a estrtura do romM, sem sobrescrever."
from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path


@dataclass
class MoveResult:
    src: Path
    dst: Path | None
    status: str        # "moved" | "skipped_exists" | "skipped_unknown" | "error"
    detail: str = ""


def destination_for(romm_dir: Path, platform: str, filename: str) -> Path:
    return romm_dir / "roms" / platform / filename


def move_rom(
    src: Path,
    romm_dir: Path,
    platform: str | None,
    overwrite: bool = False,
) -> MoveResult:
    if not platform:
        return MoveResult(src, None, "skipped_unknown", "plataforma não detectada")

    if not src.is_file():
        return MoveResult(src, None, "error", "arquivo de origem não existe")

    dst = destination_for(romm_dir, platform, src.name)
    dst.parent.mkdir(parents=True, exist_ok=True)

    if dst.exists() and not overwrite:
        return MoveResult(src, dst, "skipped_exists", f"já existe: {dst}")

    try:
        shutil.move(str(src), str(dst))
    except OSError as e:
        return MoveResult(src, dst, "error", f"falha ao mover: {e}")

    return MoveResult(src, dst, "moved", f"movido para {dst}")