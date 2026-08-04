-- ===========================================================================
-- Injeção de adulteração — o incidente do braço de recuperação
--
-- Carregar DEPOIS de functions.sql. Só o superusuário/dono das tabelas consegue
-- executar (o REVOKE no fim garante), e isso é o modelo de ameaça, não uma
-- limitação: a fronteira declarada no artigo é exatamente o administrador do
-- banco. Contra ele o REVOKE no papel da aplicação e a trigger de guarda não
-- fazem nada — quem responde é a âncora assinada que vive fora do banco.
--
-- Quatro ataques, cada um exercitando um mecanismo de detecção diferente:
--
--   T1  mutação silenciosa de payload  -> só recomputar o hash da entrada pega
--   T2  remoção de entrada no meio     -> rompe o elo (A1) / a contagem (A2)
--   T3  truncamento da cauda           -> a cadeia continua fechando sozinha;
--                                         só a cabeça/âncora denuncia
--   T4  inserção de entrada forjada    -> hash plausível, fora do encadeamento
--
-- Toda função devolve JSON com a posição atingida e o que foi feito: é a
-- VERDADE DE CAMPO da rodada, e é contra ela que se confere se o verificador
-- localizou no lugar certo. Sem isso, "detectou" não é um resultado auditável.
-- ===========================================================================

-- As triggers de guarda são desligadas pelo tempo do ataque e religadas logo
-- depois. Um adversário com este privilégio faria o mesmo; deixá-las desligadas
-- ao sair contaminaria as rodadas seguintes.
CREATE OR REPLACE FUNCTION auditlog.tamper_guard(p_table text, p_enable boolean)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    EXECUTE format('ALTER TABLE auditlog.%I %s TRIGGER %I',
                   p_table,
                   CASE WHEN p_enable THEN 'ENABLE' ELSE 'DISABLE' END,
                   'trg_' || right(p_table, 2) || '_append_only');
END
$$;

-- T1 — mutação silenciosa: o payload muda, o entry_hash armazenado não.
CREATE OR REPLACE FUNCTION auditlog.tamper_t1(p_variant text, p_seq bigint)
RETURNS jsonb
LANGUAGE plpgsql
AS $$
DECLARE
    v_tabela text := 'log_' || p_variant;
    v_antes  jsonb;
BEGIN
    PERFORM auditlog.tamper_guard(v_tabela, false);
    EXECUTE format('SELECT payload FROM auditlog.%I WHERE seq = $1', v_tabela)
       INTO v_antes USING p_seq;
    IF v_antes IS NULL THEN
        PERFORM auditlog.tamper_guard(v_tabela, true);
        RAISE EXCEPTION 'seq % não existe em %', p_seq, v_tabela;
    END IF;

    EXECUTE format(
        'UPDATE auditlog.%I SET payload = jsonb_set(payload, ''{actor}'', ''"adulterado"'') '
        'WHERE seq = $1', v_tabela) USING p_seq;
    PERFORM auditlog.tamper_guard(v_tabela, true);

    RETURN jsonb_build_object(
        'ataque', 'T1', 'variante', p_variant, 'seq_alvo', p_seq,
        'esperado_broken_seq', p_seq,
        'detectavel_por', CASE WHEN p_variant = 'a0' THEN 'nada'
                               ELSE 'recomputo do entry_hash' END,
        'payload_antes', v_antes);
END
$$;

-- T2 — remoção de uma entrada no meio do log.
--
-- Em A1 o elo seguinte deixa de fechar. Em A2 o entry_hash de cada entrada
-- continua correto e a raiz do lote muda: quem denuncia é a contagem de folhas
-- somada à raiz recomputada, e não o hash individual.
CREATE OR REPLACE FUNCTION auditlog.tamper_t2(p_variant text, p_seq bigint)
RETURNS jsonb
LANGUAGE plpgsql
AS $$
DECLARE
    v_tabela  text := 'log_' || p_variant;
    v_existe  boolean;
    v_proxima bigint;
BEGIN
    PERFORM auditlog.tamper_guard(v_tabela, false);
    EXECUTE format('SELECT true FROM auditlog.%I WHERE seq = $1', v_tabela)
       INTO v_existe USING p_seq;
    IF NOT COALESCE(v_existe, false) THEN
        PERFORM auditlog.tamper_guard(v_tabela, true);
        RAISE EXCEPTION 'seq % não existe em %', p_seq, v_tabela;
    END IF;

    EXECUTE format('SELECT min(seq) FROM auditlog.%I WHERE seq > $1', v_tabela)
       INTO v_proxima USING p_seq;
    EXECUTE format('DELETE FROM auditlog.%I WHERE seq = $1', v_tabela) USING p_seq;
    PERFORM auditlog.tamper_guard(v_tabela, true);

    RETURN jsonb_build_object(
        'ataque', 'T2', 'variante', p_variant, 'seq_alvo', p_seq,
        -- Em A1 a ruptura aparece na entrada SEGUINTE (é o prev_hash dela que
        -- deixa de casar); em A2 aparece no lote.
        'esperado_broken_seq', CASE WHEN p_variant = 'a1' THEN v_proxima ELSE p_seq END,
        'detectavel_por', CASE p_variant
                            WHEN 'a1' THEN 'elo rompido na entrada seguinte'
                            WHEN 'a2' THEN 'contagem de folhas e raiz do lote'
                            ELSE 'nada' END);
END
$$;

-- T3 — truncamento da cauda, o ataque que separa verificação interna de âncora
-- externa.
--
-- Com p_rewrite_head = true (o padrão, e o que um adversário competente faria),
-- a cabeça de A1 é reescrita para a nova última entrada: a cadeia passa a fechar
-- perfeitamente sozinha e NENHUMA verificação interna acusa nada. Só a raiz
-- assinada, que ele não consegue forjar, mostra que o log já foi mais longo.
-- É este caso que sustenta a afirmação central do artigo.
CREATE OR REPLACE FUNCTION auditlog.tamper_t3(
    p_variant      text,
    p_count        integer DEFAULT 10,
    p_rewrite_head boolean DEFAULT true
)
RETURNS jsonb
LANGUAGE plpgsql
AS $$
DECLARE
    v_tabela   text := 'log_' || p_variant;
    v_max      bigint;
    v_corte    bigint;
    v_nova     record;
BEGIN
    PERFORM auditlog.tamper_guard(v_tabela, false);
    EXECUTE format('SELECT max(seq) FROM auditlog.%I', v_tabela) INTO v_max;
    v_corte := v_max - p_count + 1;

    EXECUTE format('DELETE FROM auditlog.%I WHERE seq >= $1', v_tabela) USING v_corte;

    IF p_variant = 'a1' AND p_rewrite_head THEN
        EXECUTE format(
            'SELECT seq, entry_hash FROM auditlog.%I ORDER BY seq DESC LIMIT 1', v_tabela)
           INTO v_nova;
        UPDATE auditlog.chain_head
           SET head_seq  = COALESCE(v_nova.seq, 0),
               head_hash = COALESCE(v_nova.entry_hash, decode(repeat('00', 32), 'hex'))
         WHERE id = 1;
    END IF;

    -- Em A2 os checkpoints do trecho apagado permanecem: é o que os torna a
    -- evidência. Apagá-los também seria um quinto ataque, não este.
    PERFORM auditlog.tamper_guard(v_tabela, true);

    RETURN jsonb_build_object(
        'ataque', 'T3', 'variante', p_variant, 'seq_alvo', v_corte,
        'entradas_removidas', p_count, 'cabeca_reescrita', p_rewrite_head,
        'esperado_broken_seq', v_corte,
        'detectavel_por', CASE
            WHEN p_variant = 'a0' THEN 'nada'
            WHEN p_variant = 'a1' AND p_rewrite_head THEN 'apenas a âncora assinada'
            WHEN p_variant = 'a1' THEN 'cabeça da cadeia'
            ELSE 'checkpoint órfão e contagem de folhas' END);
END
$$;

-- T4 — inserção de entrada forjada no meio do log.
--
-- O hash é calculado sobre o conteúdo forjado, de modo que a entrada parece
-- íntegra isolada: o que não fecha é o encadeamento (A1) ou a raiz do lote (A2).
-- Insere-se em seq fracionária? Não existe — então o forjador ocupa uma posição
-- livre acima do máximo do lote alvo, que é o que um atacante consegue fazer sem
-- reescrever o log inteiro.
CREATE OR REPLACE FUNCTION auditlog.tamper_t4(p_variant text, p_seq bigint)
RETURNS jsonb
LANGUAGE plpgsql
AS $$
DECLARE
    v_tabela  text := 'log_' || p_variant;
    v_payload jsonb := jsonb_build_object(
        'op', 'forjado', 'entity_id', -1, 'actor', 'adversario',
        'pad', repeat('x', 200));
    v_ts      timestamptz := clock_timestamp();
    v_hash    bytea;
BEGIN
    PERFORM auditlog.tamper_guard(v_tabela, false);

    IF p_variant = 'a1' THEN
        -- prev_hash copiado do vizinho: a entrada forjada parece encadeada, mas o
        -- elo seguinte não fecha mais.
        SELECT digest(auditlog.entry_preimage(p_seq, v_ts, v_payload, prev_hash), 'sha256')
          INTO v_hash
          FROM auditlog.log_a1 WHERE seq = p_seq;
        INSERT INTO auditlog.log_a1 (seq, ts, payload, prev_hash, entry_hash)
        SELECT p_seq + 1, v_ts, v_payload, prev_hash, v_hash
          FROM auditlog.log_a1 WHERE seq = p_seq;
    ELSIF p_variant = 'a2' THEN
        v_hash := digest(
            auditlog.entry_preimage(p_seq, v_ts, v_payload, NULL), 'sha256');
        INSERT INTO auditlog.log_a2 (seq, ts, payload, entry_hash)
        VALUES ((SELECT max(seq) + 1 FROM auditlog.log_a2), v_ts, v_payload, v_hash);
    ELSE
        INSERT INTO auditlog.log_a0 (ts, payload) VALUES (v_ts, v_payload);
    END IF;

    PERFORM auditlog.tamper_guard(v_tabela, true);

    RETURN jsonb_build_object(
        'ataque', 'T4', 'variante', p_variant, 'seq_alvo', p_seq,
        'esperado_broken_seq', p_seq + 1,
        'detectavel_por', CASE p_variant
                            WHEN 'a1' THEN 'colisão de seq / elo rompido'
                            WHEN 'a2' THEN 'raiz do lote e contagem de folhas'
                            ELSE 'nada' END);
END
$$;

-- Nenhum papel da aplicação chega a estas funções. Quem adultera é o
-- administrador, e é essa a fronteira que o artigo declara.
REVOKE ALL ON FUNCTION auditlog.tamper_guard(text, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION auditlog.tamper_t1(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auditlog.tamper_t2(text, bigint) FROM PUBLIC;
REVOKE ALL ON FUNCTION auditlog.tamper_t3(text, integer, boolean) FROM PUBLIC;
REVOKE ALL ON FUNCTION auditlog.tamper_t4(text, bigint) FROM PUBLIC;
