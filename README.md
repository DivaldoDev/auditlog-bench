# auditlog-bench

Artefato experimental do artigo *"Blockchain Permissionada é Necessária? Uma
Avaliação Empírica do Custo de Recuperação Verificável de Integridade em Bancos
de Dados Relacionais"*.

O repositório contém a implementação das três variantes comparadas, o harness de
benchmark, o experimento de recuperação, os dados brutos coletados e os scripts
que geram as figuras do artigo a partir deles.

> **Revisão cega**: até a notificação de aceite, este repositório permanece
> privado e o artigo submetido não pode conter nenhum link que o identifique.

## A pergunta

Quando existe uma autoridade central confiável e a exigência é integridade
criptograficamente verificável, quanto custa — dentro de um SGBD relacional —
detectar uma adulteração, localizá-la e **retornar a um estado cuja integridade
um terceiro consegue provar**?

E a pergunta do título, que decorre dela: em que condição a blockchain
permissionada passa a ser necessária?

## Detectar não é recuperar

A literatura de logs criptográficos mede detecção: verificação de cadeia, prova
de inclusão. Mas encadeamento de hash dá **tamper-evidence**, não recuperação —
ele denuncia a adulteração e não devolve o estado.

- Cripto **sem** redundância detecta e não recupera.
- Redundância **sem** cripto recupera e não prova: o PITR restaura por *tempo*, e
  sem âncora externa não se sabe para qual instante voltar, porque não se sabe
  quando (nem que) a adulteração ocorreu.

O objeto medido aqui é o custo de ter as duas coisas.

**Recuperação verificável** é a produção de um estado `S'` tal que um verificador
externo, possuindo apenas as raízes assinadas e a chave pública, consegue atestar
que `S'` é o prefixo comprometido antes da adulteração e delimitar qual sufixo é
irrecuperável. Medida em quatro fases:

| Fase | O que mede |
|---|---|
| `t_det` | detectar a inconsistência contra a âncora assinada |
| `t_loc` | localizar a entrada ou o lote afetado |
| `t_rec` | reconstruir estado íntegro a partir da redundância (PITR) |
| `t_att` | atestação externa de `S'` contra as raízes assinadas |

`MTTR_v` é a soma das quatro. Reporta-se também `RPO_v`: entradas comprometidas
que não retornam **com prova**.

## As três variantes

As variantes diferem em **um eixo só: onde vive a ordenação verificável**. É essa
decomposição que permite atribuir a um mecanismo em separado tanto o custo de
recuperação quanto o overhead de escrita.

| Variante | Ordenação | O que faz |
|---|---|---|
| `A0` | nenhuma | Tabela comum, `INSERT` puro. Baseline sem âncora. |
| `A1` | na entrada | `entry_hash = sha256(seq ‖ ts ‖ payload ‖ prev_hash)` em trigger `BEFORE INSERT` com `pgcrypto`. O encadeamento impõe **ordem total** sobre as escritas, serializada por `pg_advisory_xact_lock`. |
| `A2` | no checkpoint | `entry_hash = sha256(seq ‖ ts ‖ payload)`, **sem** `prev_hash`. A raiz de Merkle de cada lote é encadeada à raiz anterior (`root_chain_hash`) e assinada com Ed25519 por um worker externo, no estilo do Signed Tree Head do Certificate Transparency. |

O contraste `A1` × `A2` aparece nos dois custos, e é o mesmo fenômeno visto de
dois lados. Em `A1` a âncora é a própria cadeia: reparar a entrada *i* obriga a
recomputar todo o sufixo *i..n*, e o custo de recuperar é proporcional à
distância até a cauda. Em `A2` a âncora é o checkpoint: a localização é
`O(log n)` por prova de inclusão e a restauração fica limitada pela **janela do
checkpoint**, independentemente do tamanho do log. A mesma ordem total que
encarece a recuperação de `A1` é a que impede sua escrita de escalar.

A chave privada de assinatura e as raízes assinadas vivem **fora do banco** —
fora do volume, fora do container. Uma âncora que reside no sistema cuja
adulteração ela deve denunciar não prova nada.

## Modelo de incidente

Adversário com privilégio de administração do banco, executando um de quatro
ataques, com a posição sorteada em três faixas do log:

`T1` mutação de payload · `T2` remoção de entrada · `T3` truncamento de cauda ·
`T4` inserção forjada.

A fronteira do modelo é o superusuário: nem o `REVOKE` no papel da aplicação nem
a trigger de guarda o contêm. É essa fronteira que a assinatura externa endereça
(não se forja a assinatura de dentro) e que a DLT endereça por replicação (o
estado correto não fica sob o mesmo administrador).

## Escopo da comparação com blockchain

O artigo **não mede** uma DLT permissionada. A comparação é indireta, por ordens
de grandeza publicadas na literatura — o mesmo método de Wüst & Gervais: critério
mais custo medido do ramo instrumentado. É o primeiro item declarado em Ameaças à
Validade. Medir uma DLT no mesmo envelope de recursos é trabalho futuro.

## Estrutura

```
paper/       artigo em LaTeX (template SBC), bibliografia e figuras
arms/        implementação do log criptográfico (A0, A1, A2) e injeção de ataques
bench/       cargas pgbench, driver da matriz, driver de recuperação e verificador externo
analysis/    parsing dos logs, estatística e geração das figuras
results/     raw/ (imutável, versionado), anchors/ (raízes assinadas) e processed/
docs/        preparação do ambiente e manual de formatação do venue
```

## Uso

```bash
make env-check           # valida o envelope de recursos antes de qualquer medição
make up                  # sobe o SUT no envelope e carrega o schema
make keygen              # par Ed25519; a privada nunca é versionada
make verify              # testes de corretude criptográfica
make checkpoint          # fecha lotes e assina as raízes em results/anchors/
make attest              # verificador externo atesta o estado contra as raízes
make bench-recover       # experimento principal: custo de recuperação verificável
make bench-matrix        # custo de escrita em regime (18 células)
make analyze             # gera figuras e tabelas em paper/figs/
```

Pré-requisitos do host: `make`, Docker Desktop com a integração WSL desta distro
ligada, e `python3`. O harness usa só a biblioteca padrão; `cryptography` é
opcional e, se ausente, a assinatura cai num Ed25519 em Python puro — o backend
efetivo fica registrado em cada rodada, porque ele muda `t_att`.

Antes da primeira medição, leia [`docs/AMBIENTE.md`](docs/AMBIENTE.md) — os
resultados só são comparáveis dentro do envelope de recursos descrito lá, e o
arquivamento de WAL fica ligado em **todas** as células: recuperação verificável
pressupõe regime de backup, e medir append sem ele compararia dois sistemas.

## Reprodutibilidade

Os dados em `results/raw/` são imutáveis: cada rodada grava um arquivo novo com o
hash da configuração que a produziu. As figuras do artigo são derivadas
exclusivamente desses arquivos por `make analyze`, sem etapa manual.

## Licença

Apache-2.0. Veja [`LICENSE`](LICENSE).
