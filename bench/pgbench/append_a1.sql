-- A1 — encadeamento estrito. A trigger toma pg_advisory_xact_lock, portanto os
-- appends concorrentes serializam: é esse custo que a variante mede.
\set entity random(1, 1000000000)
INSERT INTO auditlog.log_a1 (payload) VALUES (jsonb_build_object(
    'op', 'append', 'entity_id', :entity::bigint, 'actor', 'pgbench',
    'pad', repeat('x', 200)));
