#!/usr/bin/env python3
"""Portão de ambiente: aborta a medição em vez de produzir número contaminado.

Só biblioteca padrão, de propósito — o portão não pode depender de um venv que
pode ele mesmo estar quebrado.

Os valores em FROZEN foram congelados em 31/07/2026. Divergir de qualquer um
deles descarta as rodadas já coletadas (docs/AMBIENTE.md, Passo 6), então aqui
divergência é erro, não aviso.

Uso:
    python3 bench/driver/env_check.py            # antes de subir o SUT
    python3 bench/driver/env_check.py --up       # exige SUT no ar e conferido
"""

import argparse
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

FROZEN = {
    "mem_total_kb": 11215968,      # .wslconfig memory=11GB
    "cpus": 12,                    # .wslconfig processors=12
    "swap_total_kb": 4194304,      # .wslconfig swap=4GB
    "pg_major": 16,
    "sut": {"name": "auditlog_sut", "cpuset": "0-7", "mem_bytes": 4 * 1024**3},
    "gen": {"name": "auditlog_gen", "cpuset": "8-11", "mem_bytes": 1 * 1024**3},
    # Parâmetros do servidor que, mudando, mudam o significado do número.
    "pg_settings": {
        "fsync": "on",
        "shared_buffers": "1GB",
        "wal_compression": "off",
        "track_io_timing": "on",
        "autovacuum": "on",
    },
    # Espaço livre mínimo: a célula de 1M registros nas 3 variantes mais WAL.
    "min_free_gb": 20,
    # Acima disso a máquina não está livre e a cauda de latência mente.
    "max_loadavg1": 1.5,
}

TOLERANCE = 0.01

results = []


def check(label, ok, detail=""):
    results.append((bool(ok), label, detail))
    return bool(ok)


def meminfo():
    vals = {}
    for line in Path("/proc/meminfo").read_text().splitlines():
        k, _, v = line.partition(":")
        vals[k] = int(v.strip().split()[0])
    return vals


def near(actual, expected, tol=TOLERANCE):
    return abs(actual - expected) <= expected * tol


def docker(*args, check_rc=True):
    p = subprocess.run(["docker", *args], capture_output=True, text=True)
    if check_rc and p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or f"docker {' '.join(args)} falhou")
    return p.stdout.strip()


def check_host():
    mi = meminfo()
    check(
        "RAM do WSL2 congelada",
        near(mi["MemTotal"], FROZEN["mem_total_kb"]),
        f"MemTotal={mi['MemTotal']} kB, esperado {FROZEN['mem_total_kb']} kB",
    )
    check(
        "swap congelado",
        near(mi["SwapTotal"], FROZEN["swap_total_kb"]),
        f"SwapTotal={mi['SwapTotal']} kB",
    )
    check(
        "12 processadores visíveis",
        os.cpu_count() == FROZEN["cpus"],
        f"cpu_count={os.cpu_count()}",
    )

    load1 = os.getloadavg()[0]
    check(
        "máquina em repouso",
        load1 <= FROZEN["max_loadavg1"],
        f"loadavg[1m]={load1:.2f}, teto {FROZEN['max_loadavg1']}",
    )

    free_gb = shutil.disk_usage(REPO).free / 1024**3
    check(
        "espaço livre suficiente",
        free_gb >= FROZEN["min_free_gb"],
        f"{free_gb:.0f} GiB livres, mínimo {FROZEN['min_free_gb']}",
    )

    raw = REPO / "results" / "raw"
    check("results/raw gravável", os.access(raw, os.W_OK), str(raw))


def check_containers(require_up):
    if not shutil.which("docker"):
        check("docker disponível", False, "binário não encontrado")
        return
    try:
        docker("info", "--format", "{{.ServerVersion}}")
    except RuntimeError as e:
        check("daemon do docker no ar", False, str(e))
        return
    check("daemon do docker no ar", True)

    running = [n for n in docker("ps", "--format", "{{.Names}}").splitlines() if n]
    nossos = {FROZEN["sut"]["name"], FROZEN["gen"]["name"]}
    estranhos = [n for n in running if n not in nossos]
    check(
        "nenhum container de outro projeto no ar",
        not estranhos,
        "parar antes de medir: " + ", ".join(estranhos) if estranhos else "",
    )

    for papel in ("sut", "gen"):
        esperado = FROZEN[papel]
        nome = esperado["name"]
        if nome not in running:
            # O gerador só existe durante a carga; o SUT é exigido pelos alvos
            # de medição, que passam --up.
            check(
                f"{nome} no ar",
                not (require_up and papel == "sut"),
                "ausente" if require_up and papel == "sut" else "não está no ar (ok fora de rodada)",
            )
            continue
        hc = json.loads(docker("inspect", "--format", "{{json .HostConfig}}", nome))
        check(
            f"{nome} cpuset",
            hc.get("CpusetCpus") == esperado["cpuset"],
            f"{hc.get('CpusetCpus')!r}, esperado {esperado['cpuset']!r}",
        )
        check(
            f"{nome} mem_limit",
            hc.get("Memory") == esperado["mem_bytes"],
            f"{hc.get('Memory')} bytes, esperado {esperado['mem_bytes']}",
        )
        check(
            f"{nome} sem swap",
            hc.get("MemorySwap") == esperado["mem_bytes"],
            f"MemorySwap={hc.get('MemorySwap')}",
        )
        img = docker("inspect", "--format", "{{.Config.Image}}", nome)
        check(f"{nome} imagem", img == "postgres:16", img)


def check_server():
    nome = FROZEN["sut"]["name"]
    running = docker("ps", "--format", "{{.Names}}").splitlines()
    if nome not in running:
        return

    def show(param):
        return docker(
            "exec", nome, "psql", "-U", "postgres", "-d", "auditlog",
            "-Atc", f"show {param}",
        )

    try:
        ver = show("server_version_num")
    except RuntimeError as e:
        check("servidor responde", False, str(e))
        return
    check(
        f"PostgreSQL {FROZEN['pg_major']}",
        int(ver) // 10000 == FROZEN["pg_major"],
        f"server_version_num={ver}",
    )

    for param, esperado in FROZEN["pg_settings"].items():
        atual = show(param)
        check(f"{param}={esperado}", atual == esperado, f"atual={atual!r}")

    # synchronous_commit é o único que varia entre células: não é erro, mas
    # precisa ficar registrado junto do resultado.
    sc = show("synchronous_commit")
    results.append((True, f"synchronous_commit={sc}", "fator do experimento"))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--up", action="store_true", help="exige o SUT no ar")
    args = ap.parse_args()

    check_host()
    check_containers(args.up)
    check_server()

    largura = max(len(l) for _, l, _ in results)
    falhas = 0
    for ok, label, detail in results:
        marca = "ok  " if ok else "FALHA"
        print(f"{marca} {label.ljust(largura)}  {detail}")
        falhas += not ok

    if falhas:
        print(f"\n{falhas} verificação(ões) falharam — medição abortada.", file=sys.stderr)
        return 1
    print("\nambiente conforme o envelope congelado.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
