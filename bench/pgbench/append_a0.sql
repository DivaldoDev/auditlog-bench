-- A0 — append sem integridade (baseline).
--
-- Uma transação = um append com confirmação durável recebida pelo cliente.
-- O payload é idêntico byte a byte nas três variantes: qualquer diferença de
-- tamanho apareceria como diferença de custo do mecanismo de integridade.
\set entity random(1, 1000000000)
INSERT INTO auditlog.log_a0 (payload) VALUES (jsonb_build_object(
    'op', 'append', 'entity_id', :entity::bigint, 'actor', 'pgbench',
    'pad', repeat('x', 200)));
