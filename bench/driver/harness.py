#!/usr/bin/env python3
"""Peças comuns do harness: subir o envelope, preparar estado, rodar carga.

Só biblioteca padrão. O driver da matriz e o smoke importam daqui para que os
dois usem exatamente o mesmo caminho de código — divergência entre "o smoke que
passou" e "a rodada que valeu" é o jeito mais fácil de perder três noites.
"""

import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
RAW = REPO / "results" / "raw"

# As raízes assinadas ficam FORA de results/raw porque results/raw é montado rw
# dentro do SUT. Nenhum volume do compose alcança este diretório.
ANCHORS = REPO / "results" / "anchors"
KEYS = REPO / "keys"

SUT = "auditlog_sut"
GEN = "auditlog_gen"
REC = "auditlog_rec"
DB = "auditlog"
VARIANTS = ("a0", "a1", "a2")

# Tabelas por variante, na ordem em que precisam ser limpas.
TABLES = {
    "a0": ["auditlog.log_a0"],
    "a1": ["auditlog.log_a1"],
    "a2": ["auditlog.merkle_checkpoint", "auditlog.log_a2"],
}


def run(cmd, **kw):
    """subprocess.run que grita alto — falha silenciosa aqui custa uma rodada."""
    kw.setdefault("text", True)
    kw.setdefault("capture_output", True)
    p = subprocess.run(cmd, **kw)
    if p.returncode != 0:
        sys.stderr.write(f"$ {' '.join(map(str, cmd))}\n{p.stdout}\n{p.stderr}\n")
        raise SystemExit(f"comando falhou com código {p.returncode}")
    return p.stdout


def compose(*args, sync_commit="on"):
    env = {**os.environ, "SYNC_COMMIT": sync_commit}
    return run(["docker", "compose", *args], cwd=REPO, env=env)


def psql(sql, user="postgres", db=DB, file=None):
    cmd = ["docker", "exec", "-i", SUT, "psql", "-v", "ON_ERROR_STOP=1",
           "-U", user, "-d", db, "-Atq"]
    cmd += ["-f", file] if file else ["-c", sql]
    return run(cmd).strip()


def sut_up(sync_commit="on"):
    """Sobe o SUT no envelope congelado e espera ficar saudável.

    Recria o container quando synchronous_commit muda: é parâmetro de
    inicialização, não recarregável por SIGHUP sem ambiguidade de qual valor
    valeu para quais transações.
    """
    atual = None
    if SUT in run(["docker", "ps", "--format", "{{.Names}}"]).split():
        atual = psql("show synchronous_commit")
    if atual == sync_commit:
        redundancy_init()
        return
    compose("up", "-d", "--force-recreate" if atual else "--no-recreate", "sut",
            sync_commit=sync_commit)
    compose("up", "-d", "--wait", "sut", sync_commit=sync_commit)
    redundancy_init()


# ---------------------------------------------------------------------------
# Redundância — o outro pilar da recuperação verificável
#
# Cripto sem redundância detecta e não recupera; redundância sem cripto recupera
# e não prova. As funções abaixo cuidam do segundo pilar.
# ---------------------------------------------------------------------------


def redundancy_init():
    """Prepara /archive e /backup dentro do SUT.

    Volume nomeado do Docker nasce de root, e a imagem do PostgreSQL só ajusta a
    dona do PGDATA. Sem este chown o `archive_command` falha em silêncio: o
    arquivador reexecuta para sempre, o WAL empilha no PGDATA e a coleta produz
    células que não têm de onde ser recuperadas. `make env-check` também confere
    isto, mas prevenir aqui é mais barato que abortar lá.
    """
    run(["docker", "exec", "-u", "root", SUT, "bash", "-c",
         "mkdir -p /archive /backup && chown postgres:postgres /archive /backup "
         "&& chmod 750 /archive /backup"])
    ANCHORS.mkdir(parents=True, exist_ok=True)


def wal_flush(timeout_s=60):
    """Força a troca de segmento e espera o arquivamento alcançá-la.

    Chamado DEPOIS do último append legítimo e ANTES da injeção do ataque. Sem
    isso, a cauda do log ficaria num segmento ainda não arquivado e o RPO_v
    mediria o tamanho do segmento de WAL (16 MiB), não a variante — o
    `archive_timeout=0` do envelope é o que joga essa decisão para cá.
    """
    alvo = psql("select pg_walfile_name(pg_switch_wal())")
    for _ in range(timeout_s * 4):
        arquivado = psql("select coalesce(last_archived_wal, '') "
                         "from pg_stat_archiver")
        if arquivado >= alvo:
            return alvo
        falhou = psql("select coalesce(last_failed_wal, '') from pg_stat_archiver")
        if falhou and falhou >= alvo:
            raise SystemExit(f"arquivamento de {alvo} falhou — ver /archive no SUT")
        time.sleep(0.25)
    raise SystemExit(f"arquivamento de {alvo} não concluiu em {timeout_s}s")


def basebackup(label):
    """Cópia base para restauração, tirada de dentro do SUT.

    `-X none`: o WAL vem do arquivo, que é o arranjo clássico de PITR e o que
    permite escolher o instante-alvo depois. `-c fast` evita esperar o checkpoint
    espontâneo — o custo do backup não entra em MTTR_v (é pré-incidente), mas
    esperar 15 min por rodada tornaria o braço R inviável em uma noite.
    """
    destino = f"/backup/{label}"
    run(["docker", "exec", "-u", "postgres", SUT, "bash", "-c",
         f"rm -rf {destino} && pg_basebackup -h /var/run/postgresql -U postgres "
         f"-D {destino} -X none -c fast --format=plain"])
    tamanho = run(["docker", "exec", SUT, "du", "-sb", destino]).split()[0]
    return destino, int(tamanho)


def db_init(force=False):
    """Carga do schema. Só roda o que ainda não existe, salvo `force`.

    `schema.sql` tem CREATE TABLE puro: mudança estrutural nele não chega a um
    volume já inicializado. Quando o schema muda — e ele mudou ao introduzir
    chain_head — é `force` que realinha, derrubando o schema inteiro. Isso apaga
    dados, e por isso é explícito: `make db-reload`.
    """
    existe = psql(
        "select count(*) from pg_namespace where nspname = 'auditlog'")
    if force:
        psql("drop schema if exists auditlog cascade")
        existe = "0"
    if existe == "0":
        for arquivo in ("schema.sql", "functions.sql", "tamper.sql", "bench_role.sql"):
            psql(None, file=f"/sql/{arquivo}")
    else:
        # bench_role, functions e tamper são CREATE OR REPLACE / guardados por DO —
        # recarregar é seguro e mantém o container alinhado com o working tree.
        for arquivo in ("functions.sql", "tamper.sql", "bench_role.sql"):
            psql(None, file=f"/sql/{arquivo}")


def reset_state(variant, preload=0, chunk=50_000):
    """Estado inicial determinístico: tabela limpa, sequência reiniciada.

    `preload` é o nível de volume da célula (0, 100k, 1M). O seed entra pelo
    mesmo caminho de INSERT da carga medida — inclusive as triggers — senão o
    log pré-existente não teria hash coerente e a verificação mediria outra
    coisa.
    """
    tabelas = TABLES[variant]
    psql(f"truncate {', '.join(tabelas)} restart identity")

    # A cabeça de A1 não é truncável (é singleton) e não vive na tabela do log:
    # esquecer de rebobiná-la faria a próxima rodada começar em seq alto e a
    # verificação acusar truncamento em log recém-criado.
    if variant == "a1":
        psql("update auditlog.chain_head "
             "set head_seq = 0, head_hash = decode(repeat('00', 32), 'hex') "
             "where id = 1")

    if not preload:
        return

    alvo = f"auditlog.log_{variant}"
    feito = 0
    while feito < preload:
        n = min(chunk, preload - feito)
        psql(
            f"insert into {alvo} (payload) "
            f"select jsonb_build_object('op','seed','entity_id',i,"
            f"'actor','seed','pad',repeat('x',200)) "
            f"from generate_series(1, {n}) i"
        )
        feito += n

    if variant == "a2":
        checkpoint_batches(chunk)


def checkpoint_batches(batch=50_000):
    """Fecha em lotes as entradas de A2 ainda não cobertas por checkpoint.

    Sem assinatura: quem assina é o worker externo. Aqui só se materializa a
    raiz, porque um log A2 pré-existente sem checkpoint nenhum não representa
    nenhum sistema em operação.
    """
    while True:
        pendente = psql(
            "select count(*) from auditlog.log_a2 l "
            "where not exists (select 1 from auditlog.merkle_checkpoint c "
            "                   where l.seq between c.first_seq and c.last_seq)")
        if int(pendente) == 0:
            return
        psql(f"""
            with faixa as (
                select min(l.seq) as f,
                       min(l.seq) + {batch} - 1 as t
                  from auditlog.log_a2 l
                 where not exists (select 1 from auditlog.merkle_checkpoint c
                                    where l.seq between c.first_seq and c.last_seq)
            ), folhas as (
                select f, least(t, (select max(seq) from auditlog.log_a2)) as t
                  from faixa
            )
            insert into auditlog.merkle_checkpoint
                (first_seq, last_seq, leaf_count, merkle_root, prev_root, root_chain_hash)
            select folhas.f, folhas.t,
                   (select count(*) from auditlog.log_a2
                     where seq between folhas.f and folhas.t),
                   auditlog.batch_root(folhas.f, folhas.t),
                   anterior.merkle_root,
                   auditlog.root_chain_hash(anterior.merkle_root,
                                            auditlog.batch_root(folhas.f, folhas.t))
              from folhas
              left join lateral (
                  select merkle_root from auditlog.merkle_checkpoint
                   order by batch_id desc limit 1) anterior on true
        """)


def gen_up():
    compose("--profile", "gen", "up", "-d", "gen")


def pgbench(variant, clients, jobs, transactions=None, duration=None,
            log_prefix=None, extra=()):
    cmd = ["docker", "exec", GEN, "pgbench",
           "-n",                          # tabelas não são as do pgbench
           "-M", "prepared",              # tira parsing do caminho medido
           "-f", f"/scripts/append_{variant}.sql",
           "-c", str(clients), "-j", str(jobs)]
    if transactions:
        cmd += ["-t", str(transactions)]
    if duration:
        cmd += ["-T", str(duration)]
    if log_prefix:
        # -l dá uma linha POR TRANSAÇÃO; o agregado do pgbench não dá p95/p99.
        cmd += ["-l", f"--log-prefix={log_prefix}"]
    cmd += list(extra)
    return " ".join(cmd), run(cmd)


def parse_pgbench_logs(dirpath, prefix="pgbench"):
    """Consolida os logs por transação do pgbench em um CSV.

    Formato do pgbench: client_id transaction_no time script_no time_epoch
    time_us — `time` é a latência em microssegundos. Um arquivo por thread.
    """
    linhas, descartadas = [], 0
    for arquivo in sorted(Path(dirpath).glob(f"{prefix}.*")):
        for linha in arquivo.read_text().splitlines():
            campos = linha.split()
            if len(campos) < 6:
                descartadas += 1
                continue
            try:
                cid, txno, lat, script, epoch, us = campos[:6]
                linhas.append((int(cid), int(txno), int(lat), int(script),
                               int(epoch) + int(us) / 1e6))
            except ValueError:
                descartadas += 1
    linhas.sort(key=lambda r: r[4])
    return linhas, descartadas


def write_latency_csv(destino, linhas):
    with open(destino, "w") as f:
        f.write("client_id,tx_no,latency_us,script_no,ts_epoch\n")
        for cid, txno, lat, script, ts in linhas:
            f.write(f"{cid},{txno},{lat},{script},{ts:.6f}\n")


def env_fingerprint(sync_commit):
    """Tudo que o revisor vai querer saber sobre a rodada, junto do dado."""
    def inspect(nome, fmt):
        try:
            return run(["docker", "inspect", "--format", fmt, nome]).strip()
        except SystemExit:
            return None

    settings = {}
    for p in ("server_version", "synchronous_commit", "fsync", "shared_buffers",
              "wal_compression", "max_wal_size", "track_io_timing", "autovacuum"):
        settings[p] = psql(f"show {p}")

    return {
        "sync_commit_solicitado": sync_commit,
        "pg_settings": settings,
        "imagem_sut": inspect(SUT, "{{.Image}}"),
        "cpuset_sut": inspect(SUT, "{{.HostConfig.CpusetCpus}}"),
        "mem_sut": inspect(SUT, "{{.HostConfig.Memory}}"),
        "cpuset_gen": inspect(GEN, "{{.HostConfig.CpusetCpus}}"),
        "mem_gen": inspect(GEN, "{{.HostConfig.Memory}}"),
        "pgbench_version": run(["docker", "exec", GEN, "pgbench", "--version"]).strip(),
        "kernel": run(["uname", "-r"]).strip(),
        "mem_total_kb": int(
            Path("/proc/meminfo").read_text().split("MemTotal:")[1].split()[0]),
        "loadavg": os.getloadavg(),
    }


def prepare_dir(label, limpar=False):
    destino = RAW / label
    if destino.exists() and limpar:
        shutil.rmtree(destino)
    destino.mkdir(parents=True, exist_ok=True)
    return destino


def save_json(caminho, dados):
    Path(caminho).write_text(json.dumps(dados, indent=2, ensure_ascii=False) + "\n")
