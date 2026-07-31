# auditlog-bench

Artefato experimental do artigo *"Onde colocar a ordenação: o custo da
auditabilidade criptográfica em um log append-only em PostgreSQL"*.

O repositório contém a implementação das três variantes comparadas, o harness de
benchmark, os dados brutos coletados e os scripts que geram as figuras do artigo
a partir deles.

> **Revisão cega**: até a notificação de aceite, este repositório permanece
> privado e o artigo submetido não pode conter nenhum link que o identifique.

## A pergunta

Quando existe uma autoridade central confiável e a exigência é auditabilidade
criptograficamente verificável, quanto custa obtê-la dentro de um SGBD
relacional — e qual mecanismo responde por esse custo?

## As três variantes

As variantes diferem em **um eixo só: onde vive a ordenação verificável**. É
essa decomposição que permite atribuir o overhead a cada mecanismo em separado.

| Variante | Ordenação | O que faz |
|---|---|---|
| `A0` | nenhuma | Tabela comum, `INSERT` puro. Baseline de custo zero. |
| `A1` | na entrada | `entry_hash = sha256(seq ‖ ts ‖ payload ‖ prev_hash)` em trigger `BEFORE INSERT` com `pgcrypto`. O encadeamento impõe **ordem total** sobre as escritas, serializada por `pg_advisory_xact_lock`. |
| `A2` | no checkpoint | `entry_hash = sha256(seq ‖ ts ‖ payload)`, **sem** `prev_hash`. A raiz de Merkle de cada lote é encadeada à raiz anterior (`root_chain_hash`) e assinada com Ed25519 por um worker externo, no estilo do Signed Tree Head do Certificate Transparency. |

O contraste `A1` × `A2` é o resultado central: o encadeamento estrito não mede o
custo do SHA-256, mede o custo de linearizar as escritas. Deslocar a ordenação
para um checkpoint em lote recupera a concorrência sem perder verificabilidade.

A chave privada de assinatura vive **fora do banco**: uma chave que reside no
sistema cuja adulteração ela deve denunciar não prova nada.

## Escopo da comparação com blockchain

O artigo **não mede** uma DLT permissionada. A comparação é indireta, por ordens
de grandeza publicadas na literatura, e está declarada como limitação em Ameaças
à Validade. Medir uma DLT no mesmo envelope de recursos é trabalho futuro.

## Estrutura

```
paper/       artigo em LaTeX (template SBC), bibliografia e figuras
arms/        implementação do log criptográfico (A0, A1, A2)
bench/       cargas pgbench e o driver da matriz experimental
analysis/    parsing dos logs, estatística e geração das figuras
results/     raw/ (imutável, versionado) e processed/ (derivado)
docs/        preparação do ambiente e manual de formatação do venue
```

## Uso

```bash
make env-check      # valida o envelope de recursos antes de qualquer medição
make setup          # sobe dependências e inicializa o schema
make verify         # testes de corretude criptográfica
make bench-smoke    # rodada curta de validação (10k transações)
make bench-matrix   # matriz experimental completa (execução longa)
make analyze        # gera figuras e tabelas em paper/figs/
```

Antes da primeira medição, leia [`docs/AMBIENTE.md`](docs/AMBIENTE.md) — os
resultados só são comparáveis dentro do envelope de recursos descrito lá.

## Reprodutibilidade

Os dados em `results/raw/` são imutáveis: cada rodada grava um arquivo novo com
o hash da configuração que a produziu. As figuras do artigo são derivadas
exclusivamente desses arquivos por `make analyze`, sem etapa manual.

## Licença

Apache-2.0. Veja [`LICENSE`](LICENSE).
