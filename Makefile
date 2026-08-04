# ===========================================================================
# Ponto de entrada único do experimento.
#
# Nada de medição roda sem passar por `env-check` primeiro: o portão compara o
# estado real da máquina e dos containers com o envelope congelado em
# docs/AMBIENTE.md e aborta em vez de gerar número contaminado.
# ===========================================================================

SHELL       := /bin/bash
PY          := python3
DRIVER      := bench/driver
SUT         := auditlog_sut
DB          := auditlog
PSQL        := docker exec -i $(SUT) psql -v ON_ERROR_STOP=1 -U postgres
SYNC_COMMIT ?= on
ARGS        ?=

export SYNC_COMMIT

.PHONY: help env-check up down db-init db-reload verify bench-smoke bench-matrix \
        analyze fsync-probe reset shell clean keygen redundancy-init checkpoint \
        attest bench-recover bench-recover-smoke

help:
	@echo 'Alvos:'
	@echo '  env-check     confere o envelope congelado (RAM, cpuset, parâmetros do PG)'
	@echo '  up            sobe o SUT no envelope; SYNC_COMMIT=on|off'
	@echo '  down          derruba SUT e gerador (o volume de dados fica)'
	@echo '  db-init       carrega schema, funções, injeção de ataques e papel do gerador'
	@echo '  db-reload     recria o schema do zero (APAGA os dados do SUT)'
	@echo '  verify        testes de integridade e de adulteração em banco descartável'
	@echo ''
	@echo '  Recuperação verificável (experimento principal):'
	@echo '  keygen        gera o par Ed25519 em keys/ (privada nunca versionada)'
	@echo '  checkpoint    fecha lotes e ASSINA as raízes em results/anchors/'
	@echo '                VARIANT=a1|a2 INTERVAL=10000 LABEL=atual'
	@echo '  attest        verificador externo atesta o estado contra as raízes assinadas'
	@echo '                VARIANT=a1|a2 CONTAINER=auditlog_sut|auditlog_rec'
	@echo '  bench-recover-smoke  Gate A: um incidente de ponta a ponta em 10k'
	@echo '  bench-recover Bloco 2: braço R completo, 3 repetições, retomável'
	@echo ''
	@echo '  Custo de escrita em regime (evidência de apoio):'
	@echo '  bench-smoke   10k appends por variante + CSV de latência por transação'
	@echo '  bench-matrix  matriz de 18 células, 5 repetições, retomável'
	@echo ''
	@echo '  analyze       percentis, intervalos de confiança e figuras'
	@echo '  fsync-probe   caracteriza o disco (pg_test_fsync) em results/raw/env/'
	@echo '  reset         zera as três variantes; PRELOAD=100000 para semear volume'
	@echo '  clean         remove containers e o volume de dados (perde tudo)'

env-check:
	@$(PY) $(DRIVER)/env_check.py $(ARGS)

up:
	@docker compose up -d --wait sut
	@$(MAKE) --no-print-directory db-init
	@echo "SUT no ar em 127.0.0.1:5544 com synchronous_commit=$(SYNC_COMMIT)"

down:
	@docker compose --profile gen down

db-init: up-quiet
	@cd $(DRIVER) && $(PY) -c 'import harness; harness.db_init()'
	@echo 'schema, funções e papel bench carregados'

# Necessário depois de qualquer mudança estrutural em schema.sql: CREATE TABLE
# não alcança um volume já inicializado.
db-reload: up-quiet
	@cd $(DRIVER) && $(PY) -c 'import harness; harness.db_init(force=True)'
	@echo 'schema recriado do zero'

up-quiet:
	@docker compose up -d --wait sut >/dev/null

# Banco descartável: os testes inserem carga e encenam adulteração, e isso não
# pode contaminar o banco de medição.
verify: up-quiet
	@$(PSQL) -d postgres -c 'drop database if exists auditlog_test' >/dev/null
	@$(PSQL) -d postgres -c 'create database auditlog_test' >/dev/null
	@$(PSQL) -d auditlog_test -f /sql/schema.sql >/dev/null
	@$(PSQL) -d auditlog_test -f /sql/functions.sql >/dev/null
	@$(PSQL) -d auditlog_test -f /sql/test_integrity.sql
	@$(PSQL) -d postgres -c 'drop database auditlog_test' >/dev/null

# ---------------------------------------------------------------------------
# Recuperação verificável
# ---------------------------------------------------------------------------

VARIANT   ?= a2
INTERVAL  ?= 10000
LABEL     ?= atual
CONTAINER ?= $(SUT)

# A chave privada fica em keys/ e NUNCA entra no repositório nem no volume do
# banco. Gerar de novo com FORCE=1 invalida toda âncora já assinada.
keygen:
	@$(PY) -c 'import sys; sys.path.insert(0, "bench"); \
	  from verifier import signing; \
	  print("chave pública:", signing.keygen(force=bool("$(FORCE)")))'

redundancy-init: up-quiet
	@cd $(DRIVER) && $(PY) -c 'import harness; harness.redundancy_init()'
	@echo '/archive e /backup prontos; results/anchors/ criado'

checkpoint: up-quiet
	@$(PY) $(DRIVER)/checkpointer.py --variant $(VARIANT) \
	    --interval $(INTERVAL) --label $(LABEL) $(ARGS)

attest: up-quiet
	@$(PY) bench/verifier/verify.py attest --variant $(VARIANT) \
	    --container $(CONTAINER) --label $(LABEL) $(ARGS)

bench-recover-smoke: env-check
	@test -f $(DRIVER)/recover.py || { \
	  echo 'driver de recuperação ainda não existe (Bloco 1)'; exit 1; }
	@cd $(DRIVER) && $(PY) recover.py --smoke $(ARGS)

bench-recover:
	@test -f $(DRIVER)/recover.py || { \
	  echo 'driver de recuperação ainda não existe (Bloco 1)'; exit 1; }
	@$(PY) $(DRIVER)/env_check.py --up
	@cd $(DRIVER) && $(PY) recover.py $(ARGS)

# ---------------------------------------------------------------------------
# Custo de escrita em regime
# ---------------------------------------------------------------------------

bench-smoke: env-check
	@cd $(DRIVER) && $(PY) smoke.py $(ARGS)

bench-matrix:
	@test -f $(DRIVER)/matrix.py || { \
	  echo 'driver da matriz ainda não existe (Bloco 2)'; exit 1; }
	@$(PY) $(DRIVER)/env_check.py --up
	@cd $(DRIVER) && $(PY) matrix.py $(ARGS)

analyze:
	@test -f analysis/analyze.py || { \
	  echo 'análise ainda não existe (Bloco 3)'; exit 1; }
	@$(PY) analysis/analyze.py $(ARGS)

# Escreve dentro do PGDATA de propósito: medir outro caminho de I/O daria um
# número que não descreve o disco onde o WAL realmente cai.
fsync-probe: up-quiet
	@mkdir -p results/raw/env
	@docker exec $(SUT) /usr/lib/postgresql/16/bin/pg_test_fsync \
	    -f /var/lib/postgresql/data/fsync_probe \
	    | tee results/raw/env/pg_test_fsync.txt
	@docker exec $(SUT) rm -f /var/lib/postgresql/data/fsync_probe
	@docker exec $(SUT) psql -U postgres -Atc 'select version()' \
	    > results/raw/env/pg_version.txt

reset: up-quiet
	@cd $(DRIVER) && $(PY) -c 'import harness, os; \
	  [harness.reset_state(v, int(os.environ.get("PRELOAD", 0))) for v in harness.VARIANTS]'
	@echo "as três variantes zeradas (PRELOAD=$${PRELOAD:-0})"

shell: up-quiet
	@docker exec -it $(SUT) psql -U postgres -d $(DB)

clean:
	@docker compose --profile gen down -v
