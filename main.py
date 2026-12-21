"LISTA A PASTA DE ENTRADA E ESCANEIA TUDO"
from __future__ import annotations
from pathlib import Path
from config import ensure_paths
from scanner import scan_files


def main() -> None:
    cfg = ensure_paths()
    roms_dir = Path(cfg["roms_dir"])

    if not roms_dir.is_dir(): 
        raise SystemExit(f"Pasta não existe: {roms_dir}")

    files = [p for p in roms_dir.iterdir() if p.is_file()]
    if not files:
        print("Nenhum arquivo encontrado.")
        return

    print(f"Escaneando {len(files)} arquivo(s) com ClamAv...")
    results = scan_files(files)

    print(f"\nResultado ({len(results)}):")
    for r in results: 
        if r.status == "clean":
            print(f"    [OK]   {r.path.name}")
        elif r.status == "infected":
            print(f"    [VIRUS] {r.path.name}  ->  {r.signature}")
        else: 
            print(f"    [ERRO] {r.path.name}  ->  {r.signature}")

    infected = [r for r in results if r.status == "infected"]
    print(f"\nTotal: {len(results)} | infectados: {len(infected)}")

if __name__ == "__main__": 
    main()
