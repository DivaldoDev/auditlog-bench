-- A2 — hash por entrada, sem prev_hash: nada serializa no caminho do append.
-- O custo da ordenação verificável migra para o worker de checkpoint, medido
-- separadamente.
\set entity random(1, 1000000000)
INSERT INTO auditlog.log_a2 (payload) VALUES (jsonb_build_object(
    'op', 'append', 'entity_id', :entity::bigint, 'actor', 'pgbench',
    'pad', repeat('x', 200)));
