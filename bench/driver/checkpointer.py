#!/usr/bin/env python3
"""Worker de checkpoint: fecha lotes, assina as raízes e ancora FORA do banco.

Roda como processo separado do SGBD de propósito. A chave privada não pode morar
no sistema cuja adulteração ela deve denunciar, e a raiz assinada tampouco: as
âncoras vão para results/anchors/, que nenhum volume do compose alcança. A
assinatura gravada na tabela merkle_checkpoint é cópia de conveniência — quem
manda é o arquivo.

As duas variantes com integridade recebem âncora, na mesma cadência:

    A2  raiz de Merkle do lote, encadeada à anterior e assinada
    A1  a cabeça da cadeia (head_seq, head_hash) assinada

Sem a âncora de A1 o experimento seria injusto: apagar a cauda e reescrever a
cabeça deixa um log que fecha sozinho, e A1 perderia por não ter instrumento, não
por arquitetura. Comparar A1 com A2 exige que as duas tenham referência externa.

Uso:
    python3 bench/driver/checkpointer.py --variant a2 --interval 10000
    python3 bench/driver/checkpointer.py --variant a1 --label smoke
"""

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import harness                                                  # noqa: E402
from verifier import signing                                    # noqa: E402


def _anchor_dir(label):
    destino = harness.ANCHORS / label
    destino.mkdir(parents=True, exist_ok=True)
    return destino


def _write_anchor(label, kind, campos):
    """Assina e grava. O arquivo é a âncora; a tabela é só espelho."""
    key_id = signing.key_id()
    msg = signing.anchor_message(kind, key_id, campos)
    assinatura = signing.sign(msg)

    nome = (f"{kind}-{campos.get('batch_id', campos.get('head_seq')):012d}.json")
    caminho = _anchor_dir(label) / nome
    caminho.write_text(json.dumps({
        "kind": kind,
        "key_id": key_id,
        "campos": campos,
        "signature": assinatura.hex(),
        # Fora da mensagem assinada de propósito: são informativos, e assinar o
        # relógio do host tornaria a âncora irreproduzível na verificação.
        "backend": signing.BACKEND,
        "signed_at": datetime.now(timezone.utc).isoformat(),
    }, indent=2) + "\n")
    return caminho, assinatura


def close_and_sign_a2(interval, label, close_partial=False):
    """Fecha os lotes pendentes em faixas de `interval` entradas e assina cada um.

    Por padrão a cauda que não completa um lote fica SEM checkpoint. Não é
    descuido: entradas depois da última âncora existem em qualquer sistema real,
    não são atestáveis, e é essa faixa que o verificador reporta como
    `sem_ancora` — distinta de perda. Fechar tudo sempre esconderia o fenômeno.
    """
    fechados = []
    while True:
        pendente = int(harness.psql(
            "select count(*) from auditlog.log_a2 l where not exists ("
            "  select 1 from auditlog.merkle_checkpoint c"
            "   where l.seq between c.first_seq and c.last_seq)"))
        if pendente < interval and not (close_partial and pendente > 0):
            break

        tamanho = min(interval, pendente)
        batch_id = harness.psql(f"""
            with pendentes as (
                select l.seq from auditlog.log_a2 l
                 where not exists (select 1 from auditlog.merkle_checkpoint c
                                    where l.seq between c.first_seq and c.last_seq)
                 order by l.seq limit {tamanho}
            ), faixa as (
                select min(seq) as f, max(seq) as t, count(*)::int as n from pendentes
            )
            insert into auditlog.merkle_checkpoint
                (first_seq, last_seq, leaf_count, merkle_root, prev_root, root_chain_hash)
            select faixa.f, faixa.t, faixa.n,
                   auditlog.batch_root(faixa.f, faixa.t),
                   anterior.merkle_root,
                   auditlog.root_chain_hash(anterior.merkle_root,
                                            auditlog.batch_root(faixa.f, faixa.t))
              from faixa
              left join lateral (
                  select merkle_root from auditlog.merkle_checkpoint
                   order by batch_id desc limit 1) anterior on true
            returning batch_id
        """)

        linha = harness.psql(
            f"select batch_id, first_seq, last_seq, leaf_count, "
            f"encode(merkle_root,'hex'), coalesce(encode(prev_root,'hex'),''), "
            f"encode(root_chain_hash,'hex'), pg_current_wal_lsn() "
            f"from auditlog.merkle_checkpoint where batch_id = {batch_id}").split("|")

        campos = {
            "batch_id": int(linha[0]), "first_seq": int(linha[1]),
            "last_seq": int(linha[2]), "leaf_count": int(linha[3]),
            "merkle_root": linha[4], "prev_root": linha[5],
            "root_chain_hash": linha[6], "wal_lsn": linha[7],
        }
        caminho, assinatura = _write_anchor(label, signing.KIND_A2_CHECKPOINT, campos)

        harness.psql(
            f"update auditlog.merkle_checkpoint "
            f"set signature = decode('{assinatura.hex()}','hex'), "
            f"    key_id = '{signing.key_id()}' "
            f"where batch_id = {campos['batch_id']}")
        fechados.append({"batch_id": campos["batch_id"], "last_seq": campos["last_seq"],
                         "leaf_count": campos["leaf_count"], "anchor": str(caminho)})
    return fechados


def sign_head_a1(label):
    """Assina a cabeça atual da cadeia de A1 — o análogo do Signed Tree Head."""
    head_seq, head_hash, lsn = harness.psql(
        "select head_seq, encode(head_hash,'hex'), pg_current_wal_lsn() "
        "from auditlog.chain_head where id = 1").split("|")
    campos = {"head_seq": int(head_seq), "head_hash": head_hash, "wal_lsn": lsn}
    caminho, _ = _write_anchor(label, signing.KIND_A1_HEAD, campos)
    return [{"head_seq": campos["head_seq"], "anchor": str(caminho)}]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--variant", choices=("a1", "a2"), required=True)
    ap.add_argument("--interval", type=int, default=10_000,
                    help="entradas por checkpoint (A2); fator do experimento")
    ap.add_argument("--label", default="atual",
                    help="subdiretório em results/anchors/ — uma rodada, um label")
    ap.add_argument("--close-partial", action="store_true",
                    help="fecha também o lote incompleto da cauda")
    args = ap.parse_args()

    if not signing.PUB.exists():
        raise SystemExit("chave ausente — rodar `make keygen` antes de assinar")

    if args.variant == "a2":
        ancoras = close_and_sign_a2(args.interval, args.label, args.close_partial)
    else:
        ancoras = sign_head_a1(args.label)

    print(json.dumps({"variante": args.variant, "backend": signing.BACKEND,
                      "key_id": signing.key_id(), "label": args.label,
                      "ancoras": ancoras}, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
