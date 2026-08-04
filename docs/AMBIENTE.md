# Preparação do ambiente de medição

Este documento define o **envelope de recursos** do experimento. Nenhum
resultado é comparável fora dele, e é este texto que alimenta a seção
*Metodologia > Ambiente* do artigo. Toda alteração aqui invalida as rodadas
anteriores.

## Hardware

| Item | Valor medido |
|---|---|
| CPU | AMD Ryzen 5 5500 — 6 núcleos físicos / 12 threads |
| RAM física do host | 15,9 GiB |
| Disco | ext4 sobre VHDX em NVMe, 911 GB livres |
| SO | Windows + WSL2, kernel 6.6.114.1-microsoft-standard-WSL2 |

## Passo 0 — Ferramental do host

Verificado em 03/08/2026 e **ausente nesta máquina**: `make` não está instalado e
o CLI do Docker não está visível nesta distro do WSL. Sem os dois não há coleta,
porque todo alvo de medição passa pelo Makefile e pelo compose.

```bash
sudo apt-get update && sudo apt-get install -y make
docker --version    # tem de responder; se não, ver abaixo
```

Docker Desktop: **Settings → Resources → WSL integration** com esta distro
marcada, e o Docker Desktop em execução. A integração desligada remove o binário
`docker` de `/usr/bin`, e é isso que se observa hoje.

O `python3` do sistema basta para o harness (só biblioteca padrão). O
`cryptography` é usado para assinar as raízes; sem ele, o fallback em Python puro
assume, mas `t_att` deixa de ser comparável entre execuções — instalar:

```bash
python3 -c 'import cryptography, sys; print(cryptography.__version__)'
```

## Passo 1 — Elevar a memória do WSL2 — **já aplicado**

Por padrão o WSL2 recebe 50% da RAM do host (7,7 GiB aqui), o que é apertado
para o volume pré-existente de 1M registros somado ao gerador de carga.
`C:\Users\<seu-usuario>\.wslconfig`:

```ini
[wsl2]
memory=11GB
processors=12
swap=4GB
```

Aplicado com `wsl --shutdown` em 31/07/2026. Valor confirmado:
`MemTotal: 11215968 kB` (~10,7 GiB), 12 processadores, swap de 4 GiB.

> **Por que 11 GiB bastam**: o envelope é `Postgres` (~2 GiB) + `shared_buffers`
> e page cache para o volume de 1M + gerador de carga (~1 GiB), com folga para o
> Windows. Não há segundo sistema sob teste competindo por memória.

> **Este valor está congelado.** Alterá-lo invalida toda rodada já coletada, e
> não há prazo para recoletar. Ver *Passo 6*.

## Passo 2 — Isolamento de CPU

O gerador de carga não pode competir por núcleo com o sistema sob teste. Como
tudo roda numa máquina só, o isolamento é feito por `cpuset` disjunto no
compose:

| Papel | `cpuset` | Núcleos físicos |
|---|---|---|
| Sistema sob teste (PostgreSQL) | `0-7` | ≈ 4 |
| Gerador de carga (pgbench) | `8-11` | ≈ 2 |

O `mem_limit` é fixo e idêntico para as três variantes — A0, A1 e A2 precisam
receber exatamente o mesmo envelope, senão a atribuição de overhead por
mecanismo perde sentido. Isto é o que substitui o "host separado" e precisa
constar explicitamente na metodologia e em *Ameaças à Validade*.

## Passo 3 — Silenciar o ambiente

Durante as janelas de medição:

- parar containers de outros projetos (`docker ps` — existe um `caged_db` na
  porta 5432; usar porta e rede dedicadas para este experimento e pará-lo antes
  das rodadas);
- fechar navegador e IDE no Windows (a RAM restante depois do `.wslconfig` é
  apertada);
- desativar atualizações automáticas e qualquer tarefa agendada;
- não usar a máquina interativamente — as rodadas longas são noturnas.

`make env-check` verifica esses pré-requisitos e **aborta** a medição se algo
estiver fora, em vez de produzir números silenciosamente contaminados.

## Passo 4 — Caracterizar o armazenamento

Sem a latência de fsync, nenhum número de escrita durável é interpretável — e
um revisor vai perguntar. O binário já vem no container do PostgreSQL:

```bash
docker exec -it <container-pg> pg_test_fsync -f /var/lib/postgresql/data/fsync_probe
```

Registrar o resultado em `results/raw/env/` e reportá-lo no artigo.

## Passo 4-bis — Redundância para recuperação — **congelado em 03/08/2026**

Recuperação verificável tem dois pilares, e um deles não é criptográfico:

| Pilar | Onde vive | Sem ele |
|---|---|---|
| Âncora assinada (Ed25519) | `results/anchors/` no host | recupera-se sem provar |
| Cópia independente (PITR) | volumes `walarchive` e `backup` | detecta-se sem recuperar |

Configuração congelada no compose e conferida por `make env-check`:

- `wal_level=replica`, `archive_mode=on`,
  `archive_command=test ! -f /archive/%f && cp %p /archive/%f`;
- `archive_timeout=0` — quem força a troca de segmento é o driver, depois do
  último append legítimo e antes da injeção do ataque, para que `RPO_v` seja
  propriedade da variante e não do tamanho do segmento de WAL;
- cópia base por `pg_basebackup -X none -c fast`, em volume separado do PGDATA;
- instância de recuperação (`auditlog_rec`) no **mesmo** envelope do SUT — mesmo
  `cpuset 0-7`, mesmo `mem_limit 4g`, mesma imagem. Medir `t_rec` em máquina mais
  folgada que a de operação descreveria um sistema que não existe.

> **O arquivamento fica ligado em todas as células, inclusive nas de escrita.**
> Recuperação verificável pressupõe regime de backup; medir o append sem
> arquivamento para depois recuperar com ele compararia dois sistemas. O custo é
> uniforme entre A0/A1/A2, então a atribuição de overhead por mecanismo se
> mantém. Ligar isso depois do início da coleta invalidaria tudo — é por isso que
> a decisão está datada aqui.

As âncoras **não** ficam sob `results/raw/`: aquele diretório é montado `rw`
dentro do SUT. `results/anchors/` não aparece em nenhum volume do compose, e a
chave privada (`keys/*.key`) não entra no repositório nem no container.

## Passo 5 — Sensibilidade de durabilidade

Rodar com `synchronous_commit = on` (configuração principal — é ela que realiza
a definição operacional de "append com confirmação durável recebida pelo
cliente") e também com `off` (variante de sensibilidade). Se o resultado da tese
só se sustentar com `off`, é sinal de que estamos medindo o I/O virtualizado do
WSL2 e não a arquitetura.

## Passo 6 — O ambiente está congelado

A decisão de infraestrutura terminou em 31/07/2026, com uma única alteração
posterior: o arquivamento de WAL e a instância de recuperação, acrescentados em
03/08/2026 para que o braço de recuperação exista. Essa alteração descartou os
CSVs de *smoke* coletados antes dela — eram validação de portão, não resultado.
**Foi a última alteração admitida.**

Migrar de ambiente — outra máquina, outra alocação de RAM, outro `cpuset`, outra
versão do PostgreSQL — **descarta todas as rodadas já coletadas**, e o cronograma
não tem folga para recoletar. Não existe plano B de infraestrutura dentro deste
prazo.

Se a máquina se mostrar insuficiente durante a coleta, a saída é reduzir a
matriz (menos níveis de volume) e declarar a redução na metodologia — nunca
trocar o ambiente no meio.
