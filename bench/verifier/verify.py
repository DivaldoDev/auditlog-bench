#!/usr/bin/env python3
"""Verificador externo: detecta, localiza e ATESTA — fora do banco.

Quatro modos, e cada um corresponde a uma fase medida do braço de recuperação:

    chain    recomputa o encadeamento/as raízes a partir do CONTEÚDO das entradas
             e devolve a primeira posição rompida            -> t_det, t_loc
    anchors  confere a assinatura Ed25519 das raízes e se elas correspondem ao
             que está no banco                               -> t_det
    attest   as duas coisas sobre um estado RESTAURADO, e reporta o prefixo
             atestável e o RPO_v                             -> t_att
    proof    valida uma prova de inclusão contra a raiz ASSINADA

O verificador não confia em nada que o SGBD tenha armazenado: nem entry_hash, nem
merkle_root, nem root_chain_hash, nem a assinatura guardada na tabela. Ele lê
seq, ts e payload, recomputa tudo, e compara com a âncora que vive fora do banco.
É essa independência que dá valor probatório à atestação — verificar por dentro
seria pedir ao sistema auditado que se declare íntegro.

Uma dependência é declarada e não escondida: a forma canônica do payload é o
texto que o `jsonb` do PostgreSQL produz. O verificador não reimplementa a
canonicalização de JSON. Isso não abre brecha — alterar o payload altera esse
texto, e é isso que o verificador pega —, mas significa que a comparação é sobre
os bytes armazenados, não sobre uma renderização independente.

Saída sempre em JSON no stdout, para que o driver do experimento consiga
cronometrar e registrar sem parsing frágil.
"""

import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from verifier import signing                                    # noqa: E402

REPO = Path(__file__).resolve().parents[2]
ANCHORS = REPO / "results" / "anchors"

SEP = "\x1f"                    # o mesmo 0x1F da pré-imagem em SQL
FS = "\x01"                     # separador de campo do psql; não ocorre em jsonb
ZERO32 = "00" * 32

EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


# ---------------------------------------------------------------------------
# Leitura do banco (streaming: 1M entradas não cabem confortavelmente em lista)
# ---------------------------------------------------------------------------

def psql_stream(sql, container, db):
    cmd = ["docker", "exec", "-i", container, "psql", "-X", "-q", "-A", "-t",
           "-F", FS, "-v", "ON_ERROR_STOP=1", "-U", "postgres", "-d", db, "-c", sql]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, bufsize=1 << 20)
    for linha in proc.stdout:
        linha = linha.rstrip("\n")
        if linha:
            yield linha.split(FS)
    proc.stdout.close()
    erro = proc.stderr.read()
    if proc.wait() != 0:
        raise SystemExit(f"psql falhou: {erro.strip()}")


def psql_rows(sql, container, db):
    return list(psql_stream(sql, container, db))


# ---------------------------------------------------------------------------
# Recomputação — espelho byte a byte de arms/postgres/functions.sql
# ---------------------------------------------------------------------------

def canonical_ts(epoch_us):
    """ISO-8601 UTC com microssegundos explícitos.

    Reconstruído do epoch em microssegundos, e não do texto que o servidor
    renderiza: assim o formato da data é decidido aqui, e não pelo DateStyle nem
    pelo TimeZone da sessão do banco que está sendo auditado.
    """
    dt = EPOCH + timedelta(microseconds=int(epoch_us))
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond:06d}Z"


def entry_hash(seq, epoch_us, payload_text, prev_hex=""):
    pre = SEP.join([str(seq), canonical_ts(epoch_us), payload_text, prev_hex or ""])
    return hashlib.sha256(pre.encode("utf-8")).hexdigest()


def merkle_leaf(entry_hash_hex):
    return hashlib.sha256(b"\x00" + bytes.fromhex(entry_hash_hex)).hexdigest()


def merkle_node(esquerda_hex, direita_hex):
    return hashlib.sha256(
        b"\x01" + bytes.fromhex(esquerda_hex) + bytes.fromhex(direita_hex)).hexdigest()


def merkle_root(folhas):
    """Nível a nível, com o nó ímpar PROMOVIDO sem rehash — como no SQL.

    Promover e não duplicar é o que evita colisão entre árvores de tamanhos
    diferentes; qualquer divergência aqui em relação a functions.sql faria o
    verificador acusar adulteração em log íntegro.
    """
    if not folhas:
        return None
    nivel = list(folhas)
    while len(nivel) > 1:
        seguinte = []
        i = 0
        while i < len(nivel):
            if i + 1 < len(nivel):
                seguinte.append(merkle_node(nivel[i], nivel[i + 1]))
                i += 2
            else:
                seguinte.append(nivel[i])
                i += 1
        nivel = seguinte
    return nivel[0]


def root_chain_hash(prev_root_hex, root_hex):
    prev = bytes.fromhex(prev_root_hex or ZERO32)
    return hashlib.sha256(b"\x02" + prev + bytes.fromhex(root_hex)).hexdigest()


# ---------------------------------------------------------------------------
# Modo chain — detecção e localização
# ---------------------------------------------------------------------------

def check_a1(container, db):
    """Revalida o encadeamento e devolve a PRIMEIRA posição rompida.

    Localizar é metade do trabalho de recuperação: sem a posição, o restore não
    tem alvo e a única saída seria voltar o cluster inteiro.
    """
    sql = ("select seq, (extract(epoch from ts) * 1000000)::bigint, payload::text, "
           "encode(prev_hash, 'hex'), encode(entry_hash, 'hex') "
           "from auditlog.log_a1 order by seq")
    prev_hash = None
    ultima_seq = 0
    n = 0
    for seq, us, payload, prev_hex, hash_hex in psql_stream(sql, container, db):
        seq = int(seq)
        n += 1
        if prev_hash is not None and prev_hex != prev_hash:
            return {"ok": False, "broken_seq": seq, "entries": n,
                    "reason": "prev_hash divergente do elo anterior"}
        esperado = entry_hash(seq, us, payload, prev_hex)
        if esperado != hash_hex:
            return {"ok": False, "broken_seq": seq, "entries": n,
                    "reason": "entry_hash não corresponde ao conteúdo"}
        # Gap de seq não é adulteração por si: a cadeia de A1 é contínua em
        # relação à ordem de COMMIT, e o elo é o prev_hash, não a aritmética de
        # seq. Quem condena é o encadeamento, verificado acima.
        prev_hash, ultima_seq = hash_hex, seq

    cabeca = psql_rows("select head_seq, encode(head_hash, 'hex') "
                       "from auditlog.chain_head where id = 1", container, db)
    head_seq, head_hash = (int(cabeca[0][0]), cabeca[0][1]) if cabeca else (0, ZERO32)

    # Truncar a cauda deixa uma cadeia que fecha sozinha: só a cabeça denuncia.
    if head_seq != ultima_seq or (head_hash != (prev_hash or ZERO32)):
        return {"ok": False, "broken_seq": ultima_seq + 1, "entries": n,
                "head_seq": head_seq, "last_seq": ultima_seq,
                "reason": "cauda truncada: a cabeça não corresponde à última entrada"}

    return {"ok": True, "entries": n, "last_seq": ultima_seq, "head_seq": head_seq,
            "head_hash": head_hash}


def load_checkpoints(container, db):
    sql = ("select batch_id, first_seq, last_seq, leaf_count, "
           "encode(merkle_root, 'hex'), coalesce(encode(prev_root, 'hex'), ''), "
           "encode(root_chain_hash, 'hex') "
           "from auditlog.merkle_checkpoint order by batch_id")
    return [{"batch_id": int(b), "first_seq": int(f), "last_seq": int(l),
             "leaf_count": int(c), "merkle_root": r, "prev_root": p,
             "root_chain_hash": rc}
            for b, f, l, c, r, p, rc in psql_rows(sql, container, db)]


def check_a2(container, db):
    """Recomputa a raiz de cada lote a partir do conteúdo e o encadeamento entre lotes."""
    checkpoints = load_checkpoints(container, db)
    if not checkpoints:
        return {"ok": True, "entries": 0, "batches": 0, "checkpoints": []}

    por_ultimo_seq = {c["last_seq"]: c for c in checkpoints}
    sql = ("select seq, (extract(epoch from ts) * 1000000)::bigint, payload::text, "
           "encode(entry_hash, 'hex') from auditlog.log_a2 order by seq")

    folhas, n, atual = [], 0, iter(checkpoints)
    esperado_cp = next(atual)
    recomputado = {}
    for seq, us, payload, hash_hex in psql_stream(sql, container, db):
        seq = int(seq)
        n += 1
        esperado = entry_hash(seq, us, payload, "")
        if esperado != hash_hex:
            return {"ok": False, "broken_seq": seq, "entries": n,
                    "batch_id": esperado_cp["batch_id"],
                    "reason": "entry_hash não corresponde ao conteúdo"}
        if seq <= esperado_cp["last_seq"]:
            folhas.append(merkle_leaf(hash_hex))
        if seq in por_ultimo_seq:
            recomputado[esperado_cp["batch_id"]] = (merkle_root(folhas), len(folhas))
            folhas = []
            esperado_cp = next(atual, esperado_cp)

    prev_root = ""
    for c in checkpoints:
        raiz, contagem = recomputado.get(c["batch_id"], (None, 0))
        if contagem != c["leaf_count"]:
            return {"ok": False, "batch_id": c["batch_id"], "entries": n,
                    "leaf_count_db": c["leaf_count"], "leaf_count_recomputado": contagem,
                    "reason": "contagem de folhas divergente: entrada removida ou inserida"}
        if raiz != c["merkle_root"]:
            return {"ok": False, "batch_id": c["batch_id"], "entries": n,
                    "reason": "raiz de Merkle não corresponde ao conteúdo do lote"}
        if c["prev_root"] != prev_root:
            return {"ok": False, "batch_id": c["batch_id"], "entries": n,
                    "reason": "prev_root divergente do lote anterior"}
        if root_chain_hash(c["prev_root"], c["merkle_root"]) != c["root_chain_hash"]:
            return {"ok": False, "batch_id": c["batch_id"], "entries": n,
                    "reason": "root_chain_hash inconsistente"}
        prev_root = c["merkle_root"]

    return {"ok": True, "entries": n, "batches": len(checkpoints),
            "last_seq": checkpoints[-1]["last_seq"],
            "checkpoints": [{"batch_id": c["batch_id"], "last_seq": c["last_seq"],
                             "merkle_root": c["merkle_root"]} for c in checkpoints]}


# ---------------------------------------------------------------------------
# Modo anchors — a âncora externa contra o que o banco diz
# ---------------------------------------------------------------------------

def load_anchors(label, kind=None):
    diretorio = ANCHORS / label
    if not diretorio.is_dir():
        raise SystemExit(f"nenhuma âncora em {diretorio}")
    ancoras = [json.loads(p.read_text()) for p in sorted(diretorio.glob("*.json"))]
    if kind:
        ancoras = [a for a in ancoras if a["kind"] == kind]
    return sorted(ancoras, key=lambda a: a["campos"].get(
        "last_seq", a["campos"].get("head_seq", 0)))


def check_anchor_signatures(ancoras, publica):
    """Assinatura primeiro: âncora não assinada não vale como referência de nada."""
    validas, invalidas = [], []
    for a in ancoras:
        msg = signing.anchor_message(a["kind"], a["key_id"], a["campos"])
        if signing.verify(msg, bytes.fromhex(a["signature"]), publica):
            validas.append(a)
        else:
            invalidas.append({"kind": a["kind"], "campos": a["campos"],
                              "reason": "assinatura Ed25519 inválida"})
    return validas, invalidas


def anchor_coverage(ancoras, variante):
    """Até onde a âncora afirma que o log existia."""
    if not ancoras:
        return 0
    if variante == "a1":
        return max(int(a["campos"]["head_seq"]) for a in ancoras)
    return max(int(a["campos"]["last_seq"]) for a in ancoras)


def compare_anchor_to_db(ancoras, variante, container, db):
    """A âncora concorda com o que o banco tem AGORA?

    Divergência aqui é o sinal que nenhuma verificação interna dá: o banco pode
    estar perfeitamente consistente consigo mesmo — cadeia fechando, raízes
    batendo — e ainda assim ser uma reescrita completa do histórico.
    """
    if variante == "a1":
        cabeca = psql_rows("select head_seq, encode(head_hash, 'hex') "
                           "from auditlog.chain_head where id = 1", container, db)
        head_seq, head_hash = int(cabeca[0][0]), cabeca[0][1]
        for a in ancoras:
            c = a["campos"]
            assinada_seq = int(c["head_seq"])
            if assinada_seq > head_seq:
                return {"ok": False, "at_seq": assinada_seq,
                        "reason": "âncora cobre entradas que o banco não tem mais"}
            # Âncora antiga também vale como prova: o entry_hash daquela posição
            # tem de ser exatamente o que foi assinado. É este teste que pega a
            # reescrita do MEIO do log seguida de reencadeamento do sufixo — uma
            # cadeia que fecha sozinha e engana qualquer verificação interna.
            linha = psql_rows(
                f"select coalesce(encode(entry_hash, 'hex'), '') "
                f"from auditlog.log_a1 where seq = {assinada_seq}", container, db)
            atual = linha[0][0] if linha else ""
            if atual != c["head_hash"]:
                return {"ok": False, "at_seq": assinada_seq,
                        "reason": "entrada divergente da âncora assinada"
                                  if atual else "entrada assinada ausente do log"}
            if assinada_seq == head_seq and c["head_hash"] != head_hash:
                return {"ok": False, "at_seq": head_seq,
                        "reason": "cabeça divergente da âncora assinada"}
        return {"ok": True}

    por_id = {c["batch_id"]: c for c in load_checkpoints(container, db)}
    for a in ancoras:
        c = a["campos"]
        atual = por_id.get(int(c["batch_id"]))
        if atual is None:
            return {"ok": False, "batch_id": int(c["batch_id"]),
                    "reason": "lote assinado ausente do banco"}
        if atual["merkle_root"] != c["merkle_root"]:
            return {"ok": False, "batch_id": int(c["batch_id"]),
                    "reason": "raiz do lote divergente da âncora assinada"}
    return {"ok": True}


# ---------------------------------------------------------------------------
# Modo proof — prova de inclusão contra a raiz ASSINADA
# ---------------------------------------------------------------------------

def check_proof(seq, container, db, label):
    linhas = psql_rows(
        f"select batch_id, leaf_index, leaf_count, encode(merkle_root, 'hex'), "
        f"encode(sibling, 'hex'), sibling_level, is_right "
        f"from auditlog.inclusion_proof_a2({seq}) order by sibling_level",
        container, db)
    entrada = psql_rows(
        f"select (extract(epoch from ts) * 1000000)::bigint, payload::text "
        f"from auditlog.log_a2 where seq = {seq}", container, db)
    if not entrada:
        return {"ok": False, "seq": seq, "reason": "entrada ausente do log"}

    us, payload = entrada[0]
    atual = merkle_leaf(entry_hash(seq, us, payload, ""))
    batch_id = int(linhas[0][0]) if linhas else None
    for _, _, _, _, irmao, _, is_right in linhas:
        atual = (merkle_node(atual, irmao) if is_right == "t"
                 else merkle_node(irmao, atual))

    ancoras, _ = check_anchor_signatures(
        load_anchors(label, signing.KIND_A2_CHECKPOINT), signing.load_public())
    assinada = next((a["campos"]["merkle_root"] for a in ancoras
                     if int(a["campos"]["batch_id"]) == batch_id), None)
    if assinada is None:
        return {"ok": False, "seq": seq, "batch_id": batch_id,
                "reason": "lote sem âncora assinada — nada a que comparar"}
    return {"ok": atual == assinada, "seq": seq, "batch_id": batch_id,
            "path_len": len(linhas), "root_recomputada": atual,
            "root_assinada": assinada}


# ---------------------------------------------------------------------------
# Modo attest — a fase t_att da recuperação verificável
# ---------------------------------------------------------------------------

def attest(variante, container, db, label):
    """Atesta um estado restaurado contra as raízes assinadas.

    Devolve três números que o artigo reporta em separado:
      attested_seq  até onde o estado é comprovadamente o prefixo original;
      rpo_v         entradas que a âncora afirma terem existido e que NÃO
                    voltaram — perda com prova de perda;
      sem_ancora    entradas presentes depois da última âncora: podem estar
                    corretas, mas não há como provar. Não é o mesmo que perda, e
                    misturar as duas coisas seria mentir em qualquer direção.
    """
    publica = signing.load_public()
    kind = signing.KIND_A1_HEAD if variante == "a1" else signing.KIND_A2_CHECKPOINT
    validas, invalidas = check_anchor_signatures(load_anchors(label, kind), publica)

    conteudo = check_a1(container, db) if variante == "a1" else check_a2(container, db)
    contra_ancora = compare_anchor_to_db(validas, variante, container, db)

    anchored = anchor_coverage(validas, variante)
    if conteudo["ok"] and contra_ancora["ok"]:
        attested = min(anchored, conteudo.get("last_seq", 0))
    else:
        # Prefixo atestável termina onde a primeira divergência aparece.
        limite = conteudo.get("broken_seq") or contra_ancora.get("at_seq") or 0
        attested = min(anchored, max(0, limite - 1))

    # No caminho de falha o recomputador para antes de saber onde o log termina;
    # sem este max(seq), `sem_ancora` sairia zerado justamente nas rodadas em que
    # houve incidente — e o número que mais importa viria errado.
    no_banco = conteudo.get("last_seq")
    if no_banco is None:
        linha = psql_rows(f"select coalesce(max(seq), 0) "
                          f"from auditlog.log_{variante}", container, db)
        no_banco = int(linha[0][0]) if linha else 0
    return {
        "ok": conteudo["ok"] and contra_ancora["ok"] and not invalidas,
        "variante": variante,
        "backend_ed25519": signing.BACKEND,
        "key_id": signing.key_id(publica),
        "ancoras_validas": len(validas),
        "ancoras_invalidas": invalidas,
        "conteudo": conteudo,
        "contra_ancora": contra_ancora,
        "anchored_seq": anchored,
        "attested_seq": attested,
        "rpo_v": max(0, anchored - attested),
        "sem_ancora": max(0, no_banco - anchored),
    }


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("modo", choices=("chain", "anchors", "attest", "proof"))
    ap.add_argument("--variant", choices=("a1", "a2"), required=True)
    ap.add_argument("--container", default="auditlog_sut",
                    help="auditlog_rec quando se verifica o estado restaurado")
    ap.add_argument("--db", default="auditlog")
    ap.add_argument("--label", default="atual", help="subdiretório em results/anchors/")
    ap.add_argument("--seq", type=int, help="entrada a provar (modo proof)")
    ap.add_argument("--out", help="grava o JSON também neste arquivo")
    args = ap.parse_args()

    t0 = time.perf_counter()
    if args.modo == "chain":
        r = check_a1(args.container, args.db) if args.variant == "a1" \
            else check_a2(args.container, args.db)
    elif args.modo == "anchors":
        kind = (signing.KIND_A1_HEAD if args.variant == "a1"
                else signing.KIND_A2_CHECKPOINT)
        validas, invalidas = check_anchor_signatures(
            load_anchors(args.label, kind), signing.load_public())
        r = {"ok": not invalidas, "validas": len(validas), "invalidas": invalidas,
             "anchored_seq": anchor_coverage(validas, args.variant),
             "contra_banco": compare_anchor_to_db(validas, args.variant,
                                                  args.container, args.db)}
    elif args.modo == "proof":
        if args.variant != "a2":
            raise SystemExit("prova de inclusão só existe em A2")
        if args.seq is None:
            raise SystemExit("--seq é obrigatório no modo proof")
        r = check_proof(args.seq, args.container, args.db, args.label)
    else:
        r = attest(args.variant, args.container, args.db, args.label)

    r["modo"] = args.modo
    r["elapsed_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    saida = json.dumps(r, indent=2, ensure_ascii=False)
    print(saida)
    if args.out:
        Path(args.out).write_text(saida + "\n")
    return 0 if r.get("ok", False) else 2


if __name__ == "__main__":
    sys.exit(main())
