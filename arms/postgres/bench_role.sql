-- ===========================================================================
-- Papel de login do gerador de carga.
--
-- Separado de schema.sql porque não faz parte do artefato: é o harness. O
-- gerador entra como membro de auditlog_writer justamente para que a carga
-- exercite o mesmo envelope de privilégio da aplicação real — sem UPDATE,
-- sem DELETE, sem TRUNCATE sobre o log.
-- ===========================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bench') THEN
        CREATE ROLE bench LOGIN PASSWORD 'bench';
    END IF;
END
$$;

GRANT auditlog_writer TO bench;
