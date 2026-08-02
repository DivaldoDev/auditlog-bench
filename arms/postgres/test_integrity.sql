-- ===========================================================================
-- Teste de corretude criptográfica do log
--
-- Não é teste de desempenho: é o que sustenta a afirmação de "auditabilidade
-- verificável" no artigo. Se qualquer bloco abaixo falhar, os números de
-- benchmark são irrelevantes.
--
-- Uso:  psql -v ON_ERROR_STOP=1 -f test_integrity.sql
-- ===========================================================================

\set ON_ERROR_STOP on
\timing off

CREATE OR REPLACE FUNCTION pg_temp.check(p_label text, p_ok boolean)
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
    IF p_ok THEN
        RAISE NOTICE 'OK    %', p_label;
    ELSE
        RAISE EXCEPTION 'FALHA %', p_label;
    END IF;
END
$$;

-- ---------------------------------------------------------------------------
-- Carga de teste: 7 entradas, deliberadamente ímpar, para exercitar a
-- promoção de nó não-pareado na árvore de Merkle.
-- ---------------------------------------------------------------------------

INSERT INTO auditlog.log_a0 (payload)
SELECT jsonb_build_object('i', i, 'evento', 'teste') FROM generate_series(1, 7) i;

INSERT INTO auditlog.log_a1 (payload)
SELECT jsonb_build_object('i', i, 'evento', 'teste') FROM generate_series(1, 7) i;

INSERT INTO auditlog.log_a2 (payload)
SELECT jsonb_build_object('i', i, 'evento', 'teste') FROM generate_series(1, 7) i;

SELECT pg_temp.check('7 entradas em cada variante',
    (SELECT count(*) FROM auditlog.log_a0) = 7
 AND (SELECT count(*) FROM auditlog.log_a1) = 7
 AND (SELECT count(*) FROM auditlog.log_a2) = 7);

-- ---------------------------------------------------------------------------
-- A1 — cadeia íntegra e âncora inicial
-- ---------------------------------------------------------------------------

SELECT pg_temp.check('A1: cadeia íntegra',
    NOT EXISTS (SELECT 1 FROM auditlog.verify_chain_a1()));

SELECT pg_temp.check('A1: primeira entrada ancorada em 32 bytes nulos',
    (SELECT prev_hash FROM auditlog.log_a1 ORDER BY seq LIMIT 1)
        = decode(repeat('00', 32), 'hex'));

SELECT pg_temp.check('A1: elo n aponta para o entry_hash de n-1',
    NOT EXISTS (
        SELECT 1
          FROM auditlog.log_a1 a
          JOIN auditlog.log_a1 b ON b.seq = a.seq - 1
         WHERE a.prev_hash <> b.entry_hash));

-- seq vem da cabeça, não de uma sequência: tem de ser denso de 1 a n. Um gap
-- aqui significaria número consumido fora da trava — o garfo de volta.
SELECT pg_temp.check('A1: seq atribuída pela trigger é densa de 1 a 7',
    (SELECT array_agg(seq ORDER BY seq) FROM auditlog.log_a1)
        = ARRAY[1, 2, 3, 4, 5, 6, 7]::bigint[]);

SELECT pg_temp.check('A1: cabeça da cadeia acompanha a última entrada',
    (SELECT (head_seq, head_hash) FROM auditlog.chain_head WHERE id = 1)
        = (SELECT (seq, entry_hash) FROM auditlog.log_a1 ORDER BY seq DESC LIMIT 1));

-- ---------------------------------------------------------------------------
-- A2 — checkpoint de Merkle
-- ---------------------------------------------------------------------------

INSERT INTO auditlog.merkle_checkpoint
    (first_seq, last_seq, leaf_count, merkle_root, prev_root, root_chain_hash)
SELECT 1, 7, 7,
       auditlog.batch_root(1, 7),
       NULL,
       auditlog.root_chain_hash(NULL, auditlog.batch_root(1, 7));

SELECT pg_temp.check('A2: checkpoints consistentes',
    NOT EXISTS (SELECT 1 FROM auditlog.verify_checkpoints_a2()));

SELECT pg_temp.check('A2: prova de inclusão tem ceil(log2(7)) = 3 níveis',
    (SELECT count(*) FROM auditlog.inclusion_proof_a2(3)) = 3);

-- A folha 7 é o nó ímpar: promovido em dois níveis, portanto o caminho tem
-- menos irmãos que o de uma folha pareada. Confirmar que não estoura.
SELECT pg_temp.check('A2: folha ímpar (seq=7) produz caminho válido e mais curto',
    (SELECT count(*) FROM auditlog.inclusion_proof_a2(7)) < 3);

-- ---------------------------------------------------------------------------
-- Append-only
-- ---------------------------------------------------------------------------

DO $$
BEGIN
    BEGIN
        UPDATE auditlog.log_a1 SET payload = '{"x":1}' WHERE seq = 1;
        RAISE EXCEPTION 'FALHA append-only: UPDATE foi aceito';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'OK    UPDATE bloqueado pela guarda append-only';
    END;

    BEGIN
        DELETE FROM auditlog.log_a2 WHERE seq = 1;
        RAISE EXCEPTION 'FALHA append-only: DELETE foi aceito';
    EXCEPTION WHEN insufficient_privilege THEN
        RAISE NOTICE 'OK    DELETE bloqueado pela guarda append-only';
    END;
END
$$;

-- ---------------------------------------------------------------------------
-- Detecção de adulteração
--
-- Desabilitar a trigger exige privilégio de dono da tabela: este bloco encena
-- exatamente o adversário privilegiado que delimita o modelo de ameaça. A
-- afirmação do artigo é tamper-EVIDENCE (a fraude fica detectável), não
-- tamper-PROOF (a fraude fica impossível).
-- ---------------------------------------------------------------------------

ALTER TABLE auditlog.log_a1 DISABLE TRIGGER trg_a1_append_only;
ALTER TABLE auditlog.log_a2 DISABLE TRIGGER trg_a2_append_only;

-- (a) conteúdo alterado sem recalcular o hash
UPDATE auditlog.log_a1 SET payload = '{"i": 4, "evento": "adulterado"}' WHERE seq = 4;

SELECT pg_temp.check('A1: adulteração de conteúdo é detectada na entrada correta',
    (SELECT broken_seq FROM auditlog.verify_chain_a1()) = 4);

UPDATE auditlog.log_a1 SET payload = '{"i": 4, "evento": "teste"}' WHERE seq = 4;
SELECT pg_temp.check('A1: cadeia volta a fechar após restaurar o conteúdo',
    NOT EXISTS (SELECT 1 FROM auditlog.verify_chain_a1()));

-- (b) adversário mais capaz: altera o conteúdo E recalcula o entry_hash da
-- própria linha. A cadeia denuncia porque o elo seguinte deixa de casar.
UPDATE auditlog.log_a1
   SET payload    = '{"i": 4, "evento": "adulterado"}',
       entry_hash = digest(auditlog.entry_preimage(
                        seq, ts, '{"i": 4, "evento": "adulterado"}'::jsonb, prev_hash),
                        'sha256')
 WHERE seq = 4;

SELECT pg_temp.check('A1: reescrita com hash recalculado é detectada no elo seguinte',
    (SELECT broken_seq FROM auditlog.verify_chain_a1()) = 5);

UPDATE auditlog.log_a1
   SET payload    = '{"i": 4, "evento": "teste"}',
       entry_hash = digest(auditlog.entry_preimage(
                        seq, ts, '{"i": 4, "evento": "teste"}'::jsonb, prev_hash),
                        'sha256')
 WHERE seq = 4;

-- (c) A2: remoção silenciosa de uma entrada coberta por checkpoint
DELETE FROM auditlog.log_a2 WHERE seq = 3;

SELECT pg_temp.check('A2: remoção de entrada é detectada pela contagem de folhas',
    (SELECT count(*) FROM auditlog.verify_checkpoints_a2()) = 1);

-- (d) A2: substituição de conteúdo mantendo a contagem de folhas
INSERT INTO auditlog.log_a2 (seq, payload) VALUES (3, '{"i": 3, "evento": "forjado"}');

SELECT pg_temp.check('A2: substituição de conteúdo é detectada pela raiz de Merkle',
    (SELECT reason FROM auditlog.verify_checkpoints_a2())
        = 'raiz de Merkle não corresponde ao conteúdo do lote');

-- (e) A1: truncamento da cauda. O que sobra continua encadeado e fecha sozinho
-- — é o ataque que uma cadeia pura não vê. Quem denuncia é a cabeça, que o
-- adversário teria de adulterar num segundo lugar. Fica por último porque
-- destrói a carga de A1.
DELETE FROM auditlog.log_a1 WHERE seq = 7;

SELECT pg_temp.check('A1: cadeia dos 6 restantes ainda fecha entre si',
    NOT EXISTS (SELECT 1 FROM auditlog.verify_chain_a1(1, 6)));

SELECT pg_temp.check('A1: truncamento da cauda é detectado e localizado na cabeça',
    (SELECT (broken_seq, reason) FROM auditlog.verify_chain_a1())
        = (7::bigint, 'cauda truncada: a cabeça não corresponde à última entrada'::text));

ALTER TABLE auditlog.log_a1 ENABLE TRIGGER trg_a1_append_only;
ALTER TABLE auditlog.log_a2 ENABLE TRIGGER trg_a2_append_only;

\echo ''
\echo '=== todos os testes de integridade passaram ==='
