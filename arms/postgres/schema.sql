-- ===========================================================================
-- PostgreSQL com log criptográfico append-only
--
-- Ordem de carga:  schema.sql  ->  functions.sql
--
-- Três variantes, para que o overhead de cada mecanismo de integridade possa
-- ser atribuído separadamente no artigo:
--
--   A0  tabela comum, INSERT puro                        (baseline)
--   A1  encadeamento estrito de hash, linearizado        (custo da ordem total)
--   A2  hash por entrada + raiz de Merkle assinada em    (integridade sem
--       lote, encadeada entre lotes                       linearizar escritas)
-- ===========================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE SCHEMA IF NOT EXISTS auditlog;

-- ---------------------------------------------------------------------------
-- A0 — baseline sem integridade
-- ---------------------------------------------------------------------------

CREATE TABLE auditlog.log_a0 (
    seq     bigserial PRIMARY KEY,
    ts      timestamptz NOT NULL DEFAULT clock_timestamp(),
    payload jsonb       NOT NULL
);

-- ---------------------------------------------------------------------------
-- A1 — encadeamento estrito: entry_hash = H(seq ‖ ts ‖ payload ‖ prev_hash)
--
-- Cada entrada depende do hash da anterior, o que impõe uma ordem TOTAL sobre
-- as escritas. É essa dependência — não o custo do SHA-256 — que domina o
-- comportamento sob concorrência, e medi-la isolada é o objetivo da variante.
-- ---------------------------------------------------------------------------

-- seq NÃO vem de sequência: em A1 a posição na cadeia É a posição no log, e uma
-- sequência entrega números fora da ordem em que os appends se encadeiam. Quem
-- atribui seq é a trigger, já sob a trava da cabeça da cadeia.
CREATE TABLE auditlog.log_a1 (
    seq        bigint      PRIMARY KEY,
    ts         timestamptz NOT NULL DEFAULT clock_timestamp(),
    payload    jsonb       NOT NULL,
    prev_hash  bytea       NOT NULL,
    entry_hash bytea       NOT NULL
);

-- Cabeça da cadeia de A1: última posição e último hash.
--
-- Existe por causa do nível de isolamento. Serializar com advisory lock não
-- basta: em READ COMMITTED o snapshot do statement é tomado ANTES de a trigger
-- adquirir o lock, então dois appends concorrentes leem o mesmo prev_hash e
-- produzem um garfo — indistinguível de adulteração para o verificador.
-- Travar ESTA linha resolve as duas coisas de uma vez, porque SELECT ... FOR
-- UPDATE bloqueia e depois relê a versão mais recente já efetivada.
CREATE TABLE auditlog.chain_head (
    id        integer PRIMARY KEY DEFAULT 1,
    head_seq  bigint  NOT NULL DEFAULT 0,
    head_hash bytea   NOT NULL DEFAULT decode(repeat('00', 32), 'hex'),

    CONSTRAINT ck_chain_head_singleton CHECK (id = 1)
);

INSERT INTO auditlog.chain_head (id) VALUES (1) ON CONFLICT DO NOTHING;

-- ---------------------------------------------------------------------------
-- A2 — hash por entrada, independente das demais, mais checkpoints de Merkle
--
-- entry_hash = H(seq ‖ ts ‖ payload), sem prev_hash: entradas podem ser
-- gravadas concorrentemente. A ordenação verificável é deslocada para o
-- checkpoint em lote, no mesmo espírito do Signed Tree Head do Certificate
-- Transparency.
-- ---------------------------------------------------------------------------

CREATE TABLE auditlog.log_a2 (
    seq        bigserial PRIMARY KEY,
    ts         timestamptz NOT NULL DEFAULT clock_timestamp(),
    payload    jsonb       NOT NULL,
    entry_hash bytea       NOT NULL
);

-- Um lote fechado do log, com a raiz de Merkle das suas folhas.
--
-- root_chain_hash encadeia os lotes entre si: remover ou reordenar um lote
-- inteiro rompe a cadeia de raízes, e não apenas as folhas.
--
-- A assinatura é Ed25519 produzida FORA do banco: a chave privada não pode
-- residir no mesmo sistema cuja adulteração ela deve denunciar. O pgcrypto não
-- verifica EdDSA, portanto a verificação da assinatura também é externa.
CREATE TABLE auditlog.merkle_checkpoint (
    batch_id        bigserial   PRIMARY KEY,
    first_seq       bigint      NOT NULL,
    last_seq        bigint      NOT NULL,
    leaf_count      integer     NOT NULL,
    merkle_root     bytea       NOT NULL,
    prev_root       bytea,                     -- NULL apenas no primeiro lote
    root_chain_hash bytea       NOT NULL,
    signature       bytea,                     -- preenchida pelo worker externo
    key_id          text,
    created_at      timestamptz NOT NULL DEFAULT clock_timestamp(),

    CONSTRAINT ck_batch_range     CHECK (last_seq >= first_seq),
    CONSTRAINT ck_batch_leaf_count CHECK (leaf_count > 0)
);

CREATE INDEX ix_checkpoint_range ON auditlog.merkle_checkpoint (first_seq, last_seq);

-- Faixas de lote não podem se sobrepor, senão uma entrada poderia ser coberta
-- por duas raízes divergentes.
CREATE UNIQUE INDEX ux_checkpoint_last_seq ON auditlog.merkle_checkpoint (last_seq);

-- ---------------------------------------------------------------------------
-- Papéis e append-only
--
-- A imposição é em duas camadas porque nenhuma das duas basta sozinha:
-- o REVOKE impede o cliente da aplicação de alterar o log, e a trigger de
-- guarda impede que um GRANT acidental reabra o caminho. Nenhuma das duas
-- contém um superusuário — essa é exatamente a fronteira do modelo de ameaça
-- e está declarada como tal no artigo.
-- ---------------------------------------------------------------------------

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditlog_writer') THEN
        CREATE ROLE auditlog_writer NOLOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'auditlog_auditor') THEN
        CREATE ROLE auditlog_auditor NOLOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA auditlog TO auditlog_writer, auditlog_auditor;

GRANT SELECT, INSERT ON auditlog.log_a0, auditlog.log_a1, auditlog.log_a2
    TO auditlog_writer;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA auditlog TO auditlog_writer;

-- chain_head não é log: é o ponto de linearização de A1, e o escritor precisa
-- de UPDATE nele para poder anexar. Isso não lhe dá poder sobre o que já foi
-- gravado — avançar a cabeça sem inserir a entrada correspondente é justamente
-- o que verify_chain_a1() denuncia.
GRANT SELECT, UPDATE ON auditlog.chain_head TO auditlog_writer;

REVOKE UPDATE, DELETE, TRUNCATE
    ON auditlog.log_a0, auditlog.log_a1, auditlog.log_a2, auditlog.merkle_checkpoint
    FROM PUBLIC, auditlog_writer;

GRANT SELECT ON ALL TABLES IN SCHEMA auditlog TO auditlog_auditor;
