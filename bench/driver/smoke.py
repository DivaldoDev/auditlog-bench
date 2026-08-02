#!/usr/bin/env python3
"""Smoke do Gate A: 10k appends por variante, latência por transação em CSV.

Não é medição para o artigo — é a prova de que o caminho ponta a ponta funciona
antes de gastar três noites de coleta. Os números que ele imprime servem só para
saber se a ordem de grandeza faz sentido.

Uso:
    python3 bench/driver/smoke.py
    python3 bench/driver/smoke.py --transactions 2000 --clients 2
"""

import argparse
import time

import harness as h


def percentil(ordenados, q):
    if not ordenados:
        return float("nan")
    # Interpolação linear entre os dois vizinhos — com 10k amostras a escolha
    # do método não muda a conclusão, mas fica registrada.
    pos = (len(ordenados) - 1) * q
    lo, hi = int(pos), min(int(pos) + 1, len(ordenados) - 1)
    return ordenados[lo] + (ordenados[hi] - ordenados[lo]) * (pos - lo)


def verifica(variant):
    """Custo da verificação completa, medido do lado de fora do banco."""
    if variant == "a0":
        return None
    sql = ("select count(*) from auditlog.verify_chain_a1()" if variant == "a1"
           else "select count(*) from auditlog.verify_checkpoints_a2()")
    inicio = time.monotonic()
    quebras = int(h.psql(sql))
    return {"segundos": round(time.monotonic() - inicio, 3), "quebras": quebras}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--transactions", type=int, default=10_000,
                    help="total de transações por variante")
    ap.add_argument("--clients", type=int, default=4)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--warmup", type=int, default=500, help="transações descartadas")
    ap.add_argument("--sync-commit", default="on", choices=["on", "off"])
    ap.add_argument("--variants", nargs="+", default=list(h.VARIANTS))
    args = ap.parse_args()

    h.sut_up(sync_commit=args.sync_commit)
    h.db_init()
    h.gen_up()

    por_cliente = max(1, args.transactions // args.clients)
    resumo = []

    for variant in args.variants:
        rotulo = f"smoke/{variant}_c{args.clients}_sc{args.sync_commit}"
        destino = h.prepare_dir(rotulo, limpar=True)

        h.reset_state(variant)

        # Warm-up: primeira página, primeiro plano, primeiro checkpoint de WAL.
        # Descartado, e o estado é zerado de novo para não virar volume inicial.
        h.pgbench(variant, args.clients, args.jobs,
                  transactions=max(1, args.warmup // args.clients))
        h.reset_state(variant)

        inicio = time.monotonic()
        cmd, saida = h.pgbench(
            variant, args.clients, args.jobs, transactions=por_cliente,
            log_prefix=f"/raw/{rotulo}/pgbench")
        decorrido = time.monotonic() - inicio

        linhas, descartadas = h.parse_pgbench_logs(destino)
        h.write_latency_csv(destino / "latency.csv", linhas)

        lat = sorted(r[2] for r in linhas)
        gravadas = int(h.psql(f"select count(*) from auditlog.log_{variant}"))
        ver = verifica(variant)

        meta = {
            "variante": variant,
            "clientes": args.clients,
            "jobs": args.jobs,
            "transacoes_por_cliente": por_cliente,
            "comando": cmd,
            "duracao_s": round(decorrido, 3),
            "linhas_de_log": len(linhas),
            "linhas_descartadas": descartadas,
            "entradas_gravadas": gravadas,
            "verificacao": ver,
            "ambiente": h.env_fingerprint(args.sync_commit),
        }
        h.save_json(destino / "meta.json", meta)
        (destino / "pgbench_stdout.txt").write_text(saida)

        resumo.append({
            "variante": variant,
            "tps": len(linhas) / decorrido if decorrido else 0,
            "p50_ms": percentil(lat, 0.50) / 1000,
            "p95_ms": percentil(lat, 0.95) / 1000,
            "p99_ms": percentil(lat, 0.99) / 1000,
            "gravadas": gravadas,
            "log": len(linhas),
            "verificacao": ver,
        })

    print(f"\n{'var':4} {'tps':>9} {'p50 ms':>8} {'p95 ms':>8} {'p99 ms':>8} "
          f"{'gravadas':>9} {'verif s':>8}")
    for r in resumo:
        vs = f"{r['verificacao']['segundos']:.3f}" if r["verificacao"] else "-"
        print(f"{r['variante']:4} {r['tps']:9.1f} {r['p50_ms']:8.2f} "
              f"{r['p95_ms']:8.2f} {r['p99_ms']:8.2f} {r['gravadas']:9d} {vs:>8}")

    # O portão só passa se cada transação registrada no log virou uma entrada no
    # banco: log e tabela em desacordo significa medida contando o que não foi
    # gravado.
    falhas = [r for r in resumo if r["gravadas"] != r["log"]]
    if falhas:
        print("\nFALHA: contagem de log por transação diverge do que foi gravado:",
              ", ".join(r["variante"] for r in falhas))
        return 1
    quebrado = [r for r in resumo
                if r["verificacao"] and r["verificacao"]["quebras"]]
    if quebrado:
        print("\nFALHA: verificação acusou quebra em log recém-gravado:",
              ", ".join(r["variante"] for r in quebrado))
        return 1
    print("\nsmoke ok — latência por transação em results/raw/smoke/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
