"DETECTA O CONSOLE POR ASSINATURA DO HEADER"

from __future__ import annotations
import zipfile
from dataclasses import dataclass
from pathlib import Path

@dataclass
class Detection: 
    platform: str | None
    method: str        # "header | archive_header | extension | unknown"
    confidence: str     # "ALTO | BAIXO | NENHUM"
    detail: str = ""

#EXTENSÕES  USADAS SÓ COMO FALLBACK QUANDO O HEADER NÃO BATE
EXT_FALLBACK = {
    ".nes": "nes",
    ".gba": "gba",
    ".gb": "gb",
    ".gbc": "gbc",
    ".sfc": "snes",
    ".smc": "snes",
    ".z64": "n64",
    ".n64": "n64",
    ".v64": "n64",
    ".md": "genesis",
    ".gen": "genesis",
    ".sms": "mastersystem",
    ".gg": "gamegear",
    ".nds": "nds",
    ".cue": "psx",
    ".chd": "psx",
    ".iso": "psx",
    ".a26": "atari2600",
}

def _detect_bytes(b: bytes) -> tuple[str, str] | None:
    """Retorna (platform, detail) se reconhecer o header em `b`."""
    # NES: magic NES\x1A
    if b[:4] == b"NES\x1a":
        return "nes", "magic NES\\x1A"

    # N64: big / byte-swapped / little endian
    if b[:4] in {
        b"\x80\x37\x12\x40",
        b"\x37\x80\x40\x12",
        b"\x40\x12\x37\x80",
    }:
        return "n64", "magic N64"

    # GBA: logo Nintendo comprimido em 0x04
    if len(b) >= 0xC0 and b[0x04:0x0C] == b"\x24\xff\xae\x51\x69\x9a\xa2\x21":
        return "gba", "logo GBA em 0x04"

    # GB/GBC: logo Nintendo em 0x104
    if len(b) >= 0x150 and b[0x104:0x10C] == b"\xce\xed\x66\x66\xcc\x0d\x00\x0b":
        gbc_flag = b[0x143]
        if gbc_flag in (0x80, 0xC0):
            return "gbc", f"logo GB/GBC (flag 0x{gbc_flag:02X})"
        return "gb", "logo GB em 0x104"

    # SNES: checar header sem copier (0x7FC0) e com copier 512B (0x81C0)
    for base in (0x7FC0, 0x81C0):
        if len(b) >= base + 0x20:
            cks = int.from_bytes(b[base + 0x1E : base + 0x20], "little")
            comp = int.from_bytes(b[base + 0x1C : base + 0x1E], "little")
            if (cks ^ comp) == 0xFFFF or (cks == 0 and comp == 0):
                return "snes", f"complemento de checksum SNES @ 0x{base:X}"

    # Mega Drive / Genesis: "SEGA" em 0x100
    if len(b) >= 0x200 and b[0x100:0x104] == b"SEGA":
        return "genesis", "assinatura SEGA em 0x100"

    # Master System / Game Gear: TMR SEGA
    for off in (0x7FF0, 0x3FF0, 0x1FF0):
        if len(b) >= off + 8 and b[off:off + 8] == b"TMR SEGA":
            return "mastersystem", f"TMR SEGA @ 0x{off:X}"

    # NDS: logo Nintendo em 0xC0
    if len(b) >= 0xC4 and b[0xC0:0xC4] == b"\xcf\x56\x53\x4e":
        return "nds", "logo NDS em 0xC0"

    # PS1 ISO/BIN: CD001 no setor 16 (2048 cooked ou 2352 raw)
    for off in (0x8001, 0x9319):
        if len(b) >= off + 5 and b[off:off + 5] == b"CD001":
            return "psx", f"CD001 @ 0x{off:X}"

    return None


def _read_head(path: Path, n: int = 0x9000) -> bytes:
    with path.open("rb") as f:
        return f.read(n)


def detect_rom(path: Path) -> Detection:
    # 1) Arquivo comum: lê o cabeçalho direto
    if not zipfile.is_zipfile(path):
        head = _read_head(path)
        hit = _detect_bytes(head)
        if hit:
            return Detection(hit[0], "header", "high", hit[1])

        ext = path.suffix.lower()
        if ext in EXT_FALLBACK:
            return Detection(EXT_FALLBACK[ext], "extension", "low", f"fallback {ext}")
        return Detection(None, "unknown", "none", "sem assinatura conhecida")

    # 2) ZIP: lê em memória, sem extrair para disco (evita zip bomb/path traversal)
    try:
        with zipfile.ZipFile(path) as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            if not infos:
                return Detection(None, "unknown", "none", "zip vazio")
            # Pega o maior arquivo interno até limite seguro
            info = max(infos, key=lambda i: i.file_size)
            if info.file_size > 64 * 1024 * 1024:
                return Detection(None, "unknown", "none", "zip contém arquivo grande demais para peek")
            with zf.open(info) as fp:
                head = fp.read(0x9000)
            hit = _detect_bytes(head)
            if hit:
                return Detection(hit[0], "archive_header", "high", f"{info.filename}: {hit[1]}")
            ext = Path(info.filename).suffix.lower()
            if ext in EXT_FALLBACK:
                return Detection(EXT_FALLBACK[ext], "extension", "low", f"zip interno {ext}")
    except zipfile.BadZipFile:
        return Detection(None, "unknown", "none", "zip corrompido")

    return Detection(None, "unknown", "none", "zip sem assinatura reconhecida")
