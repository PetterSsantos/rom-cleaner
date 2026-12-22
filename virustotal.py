"CONSULTA POR HASH NA API PUBLICA DO VIRUSTOTAL - SÓ LEITURA"
from __future__ import annotations

import hashlib
import json
import os 
import time 
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path

@dataclass
class VTResult: 
    status: str
    malicious: int = 0 
    suspicious: int = 0 
    undetected: int = 0
    detail: str = ""

class RateLimiter: 
    def __init__(self, min_interval: float = 15.5) -> None:
        self.min_interval = min_interval
        self._last = 0.0

    def wait(self) -> None: 
        now = time.monotonic()
        delta = now - self._last
        if delta < self.min_interval:
            time.sleep(self.min_interval - delta)
        self._last = time.monotonic()


def sha256_file(path: Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
        return h.hexdigest()

def check_hash(
        file_hash: str,
        api_key: str | None = None, 
        limiter: RateLimiter | None = None, 
) -> VTResult:
    api_key = api_key or os.environ.get("VT_API_KEY")
    if not api_key:
        return VTResult("error", detail="VT_API_KEY não definido no ambiente")

    if limiter:
        limiter.wait()

    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{file_hash}",
        headers={"x-apikey": api_key, "accept": "application/json"},
    )

    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return VTResult("unknown", detail="hash não consta no VT")
        if e.code == 429:
            return VTResult("error", detail="rate limit (429): reduza a frequência")
        if e.code in (401, 403):
            return VTResult("error", detail="API key inválida/negada")
        return VTResult("error", detail=f"HTTP {e.code}")
    except urllib.error.URLError as e:
        return VTResult("error", detail=f"falha de rede: {e.reason}")

    stats = (
        payload.get("data", {})
        .get("attributes", {})
        .get("last_analysis_stats", {})
    )
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    undetected = int(stats.get("undetected", 0))

    if malicious > 0:
        status = "malicious"
    elif suspicious > 0:
        status = "suspicious"
    else:
        status = "clean"

    return VTResult(
        status,
        malicious=malicious,
        suspicious=suspicious,
        undetected=undetected,
        detail=f"{malicious} maliciosos / {suspicious} suspeitos / {undetected} limpos",
    )


def check_file(path: Path, api_key: str | None = None, limiter: RateLimiter | None = None) -> VTResult:
    return check_hash(sha256_file(path), api_key=api_key, limiter=limiter)