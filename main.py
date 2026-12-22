"""Pipeline completo: detectar -> ClamAV -> VirusTotal -> confirmar -> mover."""
from __future__ import annotations

import os
from pathlib import Path

from config import ensure_paths
from detector import detect_rom
from mover import move_rom
from scanner import scan_files
from virustotal import RateLimiter, check_file


def main() -> None:
    cfg = ensure_paths()
    roms_dir = Path(cfg["roms_dir"])
    romm_dir = Path(cfg["romm_dir"])

    if not roms_dir.is_dir():
        raise SystemExit(f"Pasta de entrada não existe: {roms_dir}")
    if not romm_dir.is_dir():
        raise SystemExit(f"Pasta do RomM não existe: {romm_dir}")

    files = sorted(p for p in roms_dir.iterdir() if p.is_file())
    if not files:
        print("Nenhum arquivo para processar.")
        return

    print(f"Encontrados {len(files)} arquivo(s) em {roms_dir}")

    # 1) ClamAV em lote
    print("\n[1/3] Escaneando com ClamAV...")
    clam_results = {r.path: r for r in scan_files(files)}

    # 2) Detecção de console
    print("[2/3] Detectando plataforma...")
    detections = {p: detect_rom(p) for p in files}

    # 3) VirusTotal (só se a chave existir)
    use_vt = bool(os.environ.get("VT_API_KEY"))
    vt_results = {}
    if use_vt:
        print("[3/3] Consultando VirusTotal (rate limit ~15s/arquivo)...")
        limiter = RateLimiter()
        for p in files:
            vt_results[p] = check_file(p, limiter=limiter)
    else:
        print("[3/3] VirusTotal pulado (VT_API_KEY não definida).")

    # Relatório + decisão
    print("\n" + "=" * 70)
    approved: list[tuple[Path, str]] = []
    blocked: list[tuple[Path, str]] = []

    for p in files:
        clam = clam_results.get(p)
        det = detections[p]
        vt = vt_results.get(p)

        reasons = []

        if clam and clam.status == "infected":
            reasons.append(f"ClamAV: {clam.signature}")
        elif clam and clam.status == "error":
            reasons.append(f"ClamAV erro: {clam.signature}")

        if vt:
            if vt.status == "malicious":
                reasons.append(f"VirusTotal: {vt.malicious} detecções")
            elif vt.status == "suspicious":
                reasons.append(f"VirusTotal: {vt.suspicious} suspeitas")
            elif vt.status == "error":
                reasons.append(f"VirusTotal erro: {vt.detail}")
            elif vt.status == "unknown":
                reasons.append("VirusTotal: hash desconhecido (aviso, não bloqueia)")

        if not det.platform:
            reasons.append("plataforma não detectada")

        # Bloqueio real: ClamAV infectado/erro, VT malicioso/suspeito/erro, ou sem plataforma
        hard_block = (
            (clam and clam.status in ("infected", "error"))
            or (vt and vt.status in ("malicious", "suspicious", "error"))
            or not det.platform
        )

        status_icon = "BLOQ" if hard_block else "OK  "
        print(f"[{status_icon}] {p.name}")
        print(f"        plataforma: {det.platform} ({det.confidence})")
        print(f"        clamav:     {clam.status if clam else 'n/a'}")
        print(f"        virustotal: {vt.status if vt else 'n/a'}")
        if reasons:
            for r in reasons:
                print(f"        - {r}")

        if hard_block or not det.platform:
            blocked.append((p, "; ".join(reasons) or "bloqueado"))
        else:
            approved.append((p, det.platform))

    print("=" * 70)
    print(f"Aprovados: {len(approved)} | Bloqueados: {len(blocked)}")

    if not approved:
        print("Nada para mover.")
        return

    # Confirmação explícita
    resp = input("\nMover os arquivos aprovados para o RomM? (s/N): ").strip().lower()
    if resp != "s":
        print("Operação cancelada. Nada foi movido.")
        return

    # Mover
    moved = skipped = errors = 0
    for p, platform in approved:
        res = move_rom(p, romm_dir, platform)
        if res.status == "moved":
            print(f"  [MOV] {res.detail}")
            moved += 1
        elif res.status == "skipped_exists":
            print(f"  [SKIP] {res.detail}")
            skipped += 1
        else:
            print(f"  [ERR] {res.detail}")
            errors += 1

    print(f"\nResumo: movidos={moved}, pulados(existiam)={skipped}, erros={errors}")


if __name__ == "__main__":
    main()