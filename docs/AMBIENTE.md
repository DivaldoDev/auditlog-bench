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

## Passo 5 — Sensibilidade de durabilidade

Rodar com `synchronous_commit = on` (configuração principal — é ela que realiza
a definição operacional de "append com confirmação durável recebida pelo
cliente") e também com `off` (variante de sensibilidade). Se o resultado da tese
só se sustentar com `off`, é sinal de que estamos medindo o I/O virtualizado do
WSL2 e não a arquitetura.

## Passo 6 — O ambiente está congelado

A decisão de infraestrutura terminou em 31/07/2026. Migrar de ambiente — outra
máquina, outra alocação de RAM, outro `cpuset`, outra versão do PostgreSQL —
**descarta todas as rodadas já coletadas**, e o cronograma não tem folga para
recoletar. Não existe plano B de infraestrutura dentro deste prazo.

Se a máquina se mostrar insuficiente durante a coleta, a saída é reduzir a
matriz (menos níveis de volume) e declarar a redução na metodologia — nunca
trocar o ambiente no meio.
