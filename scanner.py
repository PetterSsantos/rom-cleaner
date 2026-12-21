"CLAMSCAN"
from __future__ import annotations

import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path



@dataclass
class ScanResult: 
    path: Path
    status: str     # "OK", "INFECTED", "ERROR"
    signature: str | None = None
    raw: str | None = None

def scan_files(
    paths: list[Path], 
    clamscan_bin: str = "clamscan",
    max_filesize: str = "2000M",
    min_scansize: str = "2000M",
    timeout: int = 600,
) -> list[ScanResult]:
    if not paths:
        return []

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False) as tmp:
        tmp.write("\n".join(str(p) for p in paths))
        list_file = tmp.name

    cmd = [
        clamscan_bin, 
        f"--file-list={list_file}",
        "--no-summary",
        f"--max-filesize={max_filesize}",
        f"--max-filesize={min_scansize}",
    ]

    try: 
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout
        )
    except FileNotFoundError: 
        raise RuntimeError(
            f"'{clamscan_bin}' não encontrado. Instalae o ClamAv"
            "(ex.: `sudo apt install clamav`) e rode `freshclam` antes."
        )
    except subprocess.TimeoutExpired: 
        raise RuntimeError (
            f"clamscan excedeu {timeout}s. Reduza o lote ou aumente o timeout."
        )
    finally: 
        Path(list_file).unlink(missing_ok=True)

    #Códigos de sáida do clamscan: 0 - Limpo | 1 - Vírus encontrado | 2 - Erro.
    results = _parse_output(proc.stdout)

    if proc.returncode == 2: 
        # Erro real do clamscan (Permissão, base desatualizada e etc..)
        print("clamscan reportou erro (exit 2), stderr:")
        print(proc.stderr.strip() or "(vazio)")

    return results

def _parse_output(stdout: str) -> list[ScanResult]:
    results: list[ScanResult] = []
    for line in stdout.splitlines(): 
        line = line.strip()
        if not line: 
            continue

        if line.endswith(": OK"):
            results.append(ScanResult(Path(line[:-4]), "clean", raw=line))
            continue

        if line.endswith(" FOUND"):
            body = line[:-6]
            if ": " in body: 
                path_str, sig = body.rsplit(": ", 1)
                results.append(
                    ScanResult(Path(path_str), "infected", signature=sig, raw=line)
                )
            else: 
                results.append(ScanResult(Path(body), "infected", raw=line))
            continue

        if ": " in line: 
            path_str, msg = line.rsplit(": ", 1)
            results.append(
                ScanResult(Path(path_str), "error", signature=msg, raw=line)
            )
        else: 
            results.append(ScanResult(Path(line), "error", raw=line))

    return results