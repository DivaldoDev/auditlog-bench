-- ===========================================================================
-- Log criptográfico — funções de hash, triggers, Merkle e verificação
--
-- Carregar DEPOIS de schema.sql.
-- ===========================================================================

-- ---------------------------------------------------------------------------
-- Canonicalização
--
-- Independência entre o verificador interno e o externo exige uma serialização
-- byte-a-byte estável. Duas decisões carregam esse peso:
--
--   ts       renderizado em ISO-8601 UTC com microssegundos explícitos, para
--            não depender de TimeZone nem de DateStyle da sessão;
--   payload  o tipo jsonb já normaliza espaços, ordem de chaves e duplicatas,
--            então o seu texto é canônico por construção (jsonb, não json).
--
-- O separador 0x1F (unit separator) impede ambiguidade de concatenação: sem
-- ele, ('ab','c') e ('a','bc') produziriam a mesma pré-imagem.
-- ---------------------------------------------------------------------------

-- STABLE e não IMMUTABLE: to_char sobre timestamp é STABLE no PostgreSQL, e
-- declarar imutável o que não é abriria porta para cache de plano incorreto.
CREATE OR REPLACE FUNCTION auditlog.canonical_ts(p_ts timestamptz)
RETURNS text
LANGUAGE sql STABLE STRICT
AS $$
    SELECT to_char(p_ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"');
$$;

CREATE OR REPLACE FUNCTION auditlog.entry_preimage(
    p_seq     bigint,
    p_ts      timestamptz,
    p_payload jsonb,
    p_prev    bytea DEFAULT NULL
)
RETURNS bytea
LANGUAGE sql STABLE
AS $$
    SELECT convert_to(
               p_seq::text
               || E'\x1F' || auditlog.canonical_ts(p_ts)
               || E'\x1F' || p_payload::text
               || E'\x1F' || COALESCE(encode(p_prev, 'hex'), ''),
               'UTF8'
           );
$$;

-- ---------------------------------------------------------------------------
-- A1 — encadeamento estrito
--
-- A serialização dos appends é a trava da linha de auditlog.chain_head, e não
-- um advisory lock. A diferença não é estilística: o advisory lock serializa,
-- mas em READ COMMITTED o snapshot do statement é tomado ANTES de a trigger
-- adquirir a trava, então o SELECT que buscava o último entry_hash podia não
-- enxergar o append que acabou de efetivar. Duas transações liam o mesmo
-- prev_hash e produziam um garfo — indistinguível de adulteração para o
-- verificador. SELECT ... FOR UPDATE bloqueia e depois RELÊ a versão mais
-- recente já efetivada, o que fecha a janela e serializa de uma vez só.
--
-- Essa serialização é o custo que a variante A1 existe para medir, e não um
-- detalhe de implementação a ser otimizado.
--
-- seq também sai da cabeça, não de uma sequência: sequência entrega números
-- fora da ordem em que os appends se encadeiam, e o número consumido por uma
-- transação abortada deixaria um gap. Vindo da cabeça, o rollback desfaz
-- posição e hash juntos — a cadeia fica densa e sem garfo por construção.
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION auditlog.trg_log_a1_hash()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_seq  bigint;
    v_prev bytea;
BEGIN
    SELECT head_seq, head_hash INTO v_seq, v_prev
      FROM auditlog.chain_head
     WHERE id = 1
       FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'auditlog.chain_head ausente: schema.sql não foi carregado';
    END IF;

    -- Raiz da cadeia: 32 bytes zerados (o DEFAULT de head_hash), para que a
    -- primeira entrada tenha a mesma forma de pré-imagem que todas as outras.
    -- decode/hex e não repeat('\000',32): com standard_conforming_strings ligado
    -- aquele literal produziria os quatro caracteres "\000", não um byte nulo.
    NEW.seq        := v_seq + 1;
    NEW.prev_hash  := v_prev;
    NEW.entry_hash := digest(
        auditlog.entry_preimage(NEW.seq, NEW.ts, NEW.payload, v_prev), 'sha256');

    UPDATE auditlog.chain_head
       SET head_seq  = NEW.seq,
           head_hash = NEW.entry_hash
     WHERE id = 1;

    RETURN NEW;
END
$$;

-- OR REPLACE em todas as triggers: o arquivo precisa ser recarregável sobre um
-- banco já inicializado, senão o harness não consegue realinhar o SUT com o
-- código sem destruir o volume.
CREATE OR REPLACE TRIGGER trg_log_a1_hash
    BEFORE INSERT ON auditlog.log_a1
    FOR EACH ROW EXECUTE FUNCTION auditlog.trg_log_a1_hash();

-- ---------------------------------------------------------------------------
-- A2 — hash por entrada, sem dependência da anterior
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION auditlog.trg_log_a2_hash()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    NEW.entry_hash := digest(
        auditlog.entry_preimage(NEW.seq, NEW.ts, NEW.payload, NULL), 'sha256');
    RETURN NEW;
END
$$;

CREATE OR REPLACE TRIGGER trg_log_a2_hash
    BEFORE INSERT ON auditlog.log_a2
    FOR EACH ROW EXECUTE FUNCTION auditlog.trg_log_a2_hash();

-- ---------------------------------------------------------------------------
-- Guarda de append-only
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION auditlog.trg_append_only()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'log append-only: % negado em %', TG_OP, TG_TABLE_NAME
        USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE OR REPLACE TRIGGER trg_a0_append_only BEFORE UPDATE OR DELETE ON auditlog.log_a0
    FOR EACH STATEMENT EXECUTE FUNCTION auditlog.trg_append_only();
CREATE OR REPLACE TRIGGER trg_a1_append_only BEFORE UPDATE OR DELETE ON auditlog.log_a1
    FOR EACH STATEMENT EXECUTE FUNCTION auditlog.trg_append_only();
CREATE OR REPLACE TRIGGER trg_a2_append_only BEFORE UPDATE OR DELETE ON auditlog.log_a2
    FOR EACH STATEMENT EXECUTE FUNCTION auditlog.trg_append_only();

-- ---------------------------------------------------------------------------
-- Árvore de Merkle
--
-- Separação de domínio entre folha (0x00) e nó interno (0x01) seguindo a
-- construção do RFC 6962: sem ela, um atacante poderia apresentar um nó
-- interno como se fosse uma folha (second-preimage sobre a árvore).
--
-- Nó ímpar é promovido ao nível seguinte sem ser rehashado, também como no
-- RFC 6962 — duplicá-lo, como fazem algumas implementações de Bitcoin,
-- introduz colisão de árvores de tamanhos diferentes.
-- ---------------------------------------------------------------------------

CREATE OR REPLACE FUNCTION auditlog.merkle_leaf(p_entry_hash bytea)
RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT
AS $$
    SELECT digest('\x00'::bytea || p_entry_hash, 'sha256');
$$;

CREATE OR REPLACE FUNCTION auditlog.merkle_node(p_left bytea, p_right bytea)
RETURNS bytea
LANGUAGE sql IMMUTABLE STRICT
AS $$
    SELECT digest('\x01'::bytea || p_left || p_right, 'sha256');
$$;

CREATE OR REPLACE FUNCTION auditlog.merkle_root(p_leaves bytea[])
RETURNS bytea
LANGUAGE plpgsql IMMUTABLE
AS $$
DECLARE
    v_level bytea[] := p_leaves;
    v_next  bytea[];
    i       integer;
BEGIN
    IF v_level IS NULL OR array_length(v_level, 1) IS NULL THEN
        RETURN NULL;
    END IF;

    WHILE array_length(v_level, 1) > 1 LOOP
        v_next := ARRAY[]::bytea[];
        i := 1;
        WHILE i <= array_length(v_level, 1) LOOP
            IF i + 1 <= array_length(v_level, 1) THEN
                v_next := v_next || auditlog.merkle_node(v_level[i], v_level[i + 1]);
                i := i + 2;
            ELSE
                v_next := v_next || v_level[i];   -- nó ímpar promovido
                i := i + 1;
            END IF;
        END LOOP;
        v_level := v_next;
    END LOOP;

    RETURN v_level[1];
END
$$;

-- Raiz do lote diretamente do log, na ordem de seq.
CREATE OR REPLACE FUNCTION auditlog.batch_root(p_first_seq bigint, p_last_seq bigint)
RETURNS bytea
LANGUAGE sql STABLE
AS $$
    SELECT auditlog.merkle_root(
               array_agg(auditlog.merkle_leaf(entry_hash) ORDER BY seq))
      FROM auditlog.log_a2
     WHERE seq BETWEEN p_first_seq AND p_last_seq;
$$;

CREATE OR REPLACE FUNCTION auditlog.root_chain_hash(p_prev_root bytea, p_root bytea)
RETURNS bytea
LANGUAGE sql IMMUTABLE
AS $$
    SELECT digest('\x02'::bytea || COALESCE(p_prev_root, decode(repeat('00', 32), 'hex'))
                                || p_root, 'sha256');
$$;

-- ---------------------------------------------------------------------------
-- Verificação
-- ---------------------------------------------------------------------------

-- A1: revalidação sequencial da cadeia. Retorna a primeira entrada em que a
-- cadeia rompe, ou nenhuma linha se o intervalo está íntegro.
--
-- Percorre a ordem materializada de seq (e não seq+1 aritmético) porque um
-- intervalo pedido pelo chamador pode começar em qualquer lugar do log.
--
-- Na verificação do log INTEIRO ainda se confere a cabeça: apagar as últimas
-- entradas deixa uma cadeia que continua fechando sozinha, e só a cabeça — que
-- o adversário teria de adulterar em separado — denuncia o truncamento.
CREATE OR REPLACE FUNCTION auditlog.verify_chain_a1(
    p_from_seq bigint DEFAULT 1,
    p_to_seq   bigint DEFAULT NULL
)
RETURNS TABLE (broken_seq bigint, reason text)
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    r          record;
    v_prev     bytea := NULL;
    v_expected bytea;
    v_last_seq bigint := NULL;
    v_head     record;
BEGIN
    FOR r IN
        SELECT seq, ts, payload, prev_hash, entry_hash
          FROM auditlog.log_a1
         WHERE seq >= p_from_seq
           AND (p_to_seq IS NULL OR seq <= p_to_seq)
         ORDER BY seq
    LOOP
        -- Na primeira entrada do intervalo o prev_hash é aceito como âncora:
        -- verificar um sufixo da cadeia não requer reler o prefixo inteiro.
        IF v_prev IS NOT NULL AND r.prev_hash <> v_prev THEN
            RETURN QUERY SELECT r.seq, 'prev_hash divergente do elo anterior'::text;
            RETURN;
        END IF;

        v_expected := digest(
            auditlog.entry_preimage(r.seq, r.ts, r.payload, r.prev_hash), 'sha256');

        IF v_expected <> r.entry_hash THEN
            RETURN QUERY SELECT r.seq, 'entry_hash não corresponde ao conteúdo'::text;
            RETURN;
        END IF;

        v_prev     := r.entry_hash;
        v_last_seq := r.seq;
    END LOOP;

    IF p_from_seq > 1 OR p_to_seq IS NOT NULL THEN
        RETURN;                       -- sufixo/janela: não há cabeça a conferir
    END IF;

    SELECT head_seq, head_hash INTO v_head FROM auditlog.chain_head WHERE id = 1;

    IF v_last_seq IS NULL THEN        -- log vazio
        IF v_head.head_seq <> 0 THEN
            RETURN QUERY SELECT v_head.head_seq,
                'log vazio, mas a cabeça aponta para uma entrada'::text;
        END IF;
    ELSIF v_last_seq <> v_head.head_seq OR v_prev <> v_head.head_hash THEN
        RETURN QUERY SELECT v_head.head_seq,
            'cauda truncada: a cabeça não corresponde à última entrada'::text;
    END IF;
END
$$;

-- A2: recomputa a raiz de cada lote e o encadeamento entre lotes.
-- A assinatura Ed25519 NÃO é verificada aqui — o pgcrypto não implementa
-- EdDSA e, ainda que implementasse, verificar a assinatura dentro do sistema
-- auditado não teria valor probatório.
CREATE OR REPLACE FUNCTION auditlog.verify_checkpoints_a2()
RETURNS TABLE (batch_id bigint, reason text)
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    r      record;
    v_prev bytea := NULL;
    v_root bytea;
BEGIN
    FOR r IN
        SELECT c.batch_id, c.first_seq, c.last_seq, c.leaf_count,
               c.merkle_root, c.prev_root, c.root_chain_hash
          FROM auditlog.merkle_checkpoint c
         ORDER BY c.batch_id
    LOOP
        IF r.prev_root IS DISTINCT FROM v_prev THEN
            RETURN QUERY SELECT r.batch_id, 'prev_root divergente do lote anterior'::text;
            RETURN;
        END IF;

        IF r.leaf_count <> (SELECT count(*) FROM auditlog.log_a2
                             WHERE seq BETWEEN r.first_seq AND r.last_seq) THEN
            RETURN QUERY SELECT r.batch_id, 'contagem de folhas divergente: entrada removida ou inserida'::text;
            RETURN;
        END IF;

        v_root := auditlog.batch_root(r.first_seq, r.last_seq);

        IF v_root IS DISTINCT FROM r.merkle_root THEN
            RETURN QUERY SELECT r.batch_id, 'raiz de Merkle não corresponde ao conteúdo do lote'::text;
            RETURN;
        END IF;

        IF auditlog.root_chain_hash(r.prev_root, r.merkle_root) <> r.root_chain_hash THEN
            RETURN QUERY SELECT r.batch_id, 'root_chain_hash inconsistente'::text;
            RETURN;
        END IF;

        v_prev := r.merkle_root;
    END LOOP;
END
$$;

-- Prova de inclusão: caminho de irmãos O(log n) da folha até a raiz do lote.
-- A ordem do array é da folha para a raiz, e is_right diz de que lado o irmão
-- entra na concatenação — sem isso o verificador externo não sabe recompor.
CREATE OR REPLACE FUNCTION auditlog.inclusion_proof_a2(p_seq bigint)
RETURNS TABLE (
    batch_id     bigint,
    leaf_index   integer,
    leaf_count   integer,
    merkle_root  bytea,
    sibling      bytea,
    sibling_level integer,
    is_right     boolean
)
LANGUAGE plpgsql STABLE
AS $$
DECLARE
    v_cp      record;
    v_level   bytea[];
    v_next    bytea[];
    v_idx     integer;
    v_lvl     integer := 0;
    i         integer;
BEGIN
    SELECT c.batch_id, c.first_seq, c.last_seq, c.leaf_count, c.merkle_root
      INTO v_cp
      FROM auditlog.merkle_checkpoint c
     WHERE p_seq BETWEEN c.first_seq AND c.last_seq;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'seq % ainda não foi coberta por um checkpoint', p_seq;
    END IF;

    SELECT array_agg(auditlog.merkle_leaf(l.entry_hash) ORDER BY l.seq)
      INTO v_level
      FROM auditlog.log_a2 l
     WHERE l.seq BETWEEN v_cp.first_seq AND v_cp.last_seq;

    SELECT count(*) INTO v_idx
      FROM auditlog.log_a2 l
     WHERE l.seq BETWEEN v_cp.first_seq AND p_seq;   -- índice 1-based da folha

    WHILE array_length(v_level, 1) > 1 LOOP
        IF v_idx % 2 = 1 THEN
            IF v_idx + 1 <= array_length(v_level, 1) THEN
                RETURN QUERY SELECT v_cp.batch_id, v_idx, v_cp.leaf_count,
                                    v_cp.merkle_root, v_level[v_idx + 1], v_lvl, true;
            END IF;
            -- nó ímpar sem par: promovido, não gera irmão neste nível
        ELSE
            RETURN QUERY SELECT v_cp.batch_id, v_idx, v_cp.leaf_count,
                                v_cp.merkle_root, v_level[v_idx - 1], v_lvl, false;
        END IF;

        v_next := ARRAY[]::bytea[];
        i := 1;
        WHILE i <= array_length(v_level, 1) LOOP
            IF i + 1 <= array_length(v_level, 1) THEN
                v_next := v_next || auditlog.merkle_node(v_level[i], v_level[i + 1]);
                i := i + 2;
            ELSE
                v_next := v_next || v_level[i];
                i := i + 1;
            END IF;
        END LOOP;

        v_idx   := (v_idx + 1) / 2;
        v_level := v_next;
        v_lvl   := v_lvl + 1;
    END LOOP;
END
$$;
