#!/usr/bin/env python3
"""Assinatura das raízes de checkpoint — a âncora externa do log.

Um único lugar decide o backend de Ed25519, porque o worker que assina e o
verificador que confere precisam concordar byte a byte, e porque o nome do
backend precisa aparecer no meta.json de toda rodada: t_att medido com
`cryptography` e com o fallback em Python puro não são o mesmo número.

A mensagem assinada é canônica e explícita (`anchor_message`). Assinar o JSON
serializado seria frágil: ordem de chaves, espaços e escape mudam com a versão da
biblioteca, e a assinatura pararia de fechar sem ninguém ter adulterado nada.
"""

import os
from pathlib import Path

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey, Ed25519PublicKey)
    BACKEND = "cryptography"
except ImportError:                        # pragma: no cover - caminho de fallback
    from . import ed25519_ref
    BACKEND = "ed25519_ref (Python puro)"


KEY_DIR = Path(__file__).resolve().parents[2] / "keys"
PRIV = KEY_DIR / "checkpoint_ed25519.key"
PUB = KEY_DIR / "checkpoint_ed25519.pub"

# Separador de domínio da mensagem assinada: a mesma chave nunca deve produzir
# assinatura válida para dois tipos de objeto diferentes.
DOMAIN = b"auditlog-checkpoint-v1"
SEP = b"\x1f"                              # mesmo separador da pré-imagem em SQL


# Tipos de âncora. A1 e A2 precisam dos DOIS, senão o braço de recuperação não
# compara coisas comparáveis: sem âncora externa, apagar a cauda de A1 e reescrever
# a cabeça é indetectável, e A1 perderia por falta de instrumento, não por
# arquitetura. A cadência de assinatura é a mesma nas duas variantes.
KIND_A1_HEAD = "a1_head"
KIND_A2_CHECKPOINT = "a2_checkpoint"

# Campos que compõem a mensagem assinada, por tipo, na ordem em que entram.
#
# `wal_lsn` é assinado junto e não é metadado solto: é ele que dá ALVO à
# restauração. A âncora passa a afirmar "neste ponto do WAL, o log era este", e o
# PITR deixa de ser "volte para um instante que eu chutei" para ser "volte para o
# último ponto que eu consigo provar". É a diferença entre recuperar e recuperar
# de forma verificável, e é o que a variante A0 não tem.
ANCHOR_FIELDS = {
    KIND_A1_HEAD: ("head_seq", "head_hash", "wal_lsn"),
    KIND_A2_CHECKPOINT: ("batch_id", "first_seq", "last_seq", "leaf_count",
                         "merkle_root", "prev_root", "root_chain_hash", "wal_lsn"),
}


def anchor_message(kind, key_id, campos):
    """Pré-imagem da assinatura da âncora.

    O nome de cada campo entra na mensagem junto com o valor, e o tipo da âncora
    entra antes de tudo: assim a mesma chave não produz assinatura válida para
    dois objetos diferentes, e uma raiz não pode ser reapresentada como se fosse
    de outro lote. A faixa de seq e o `leaf_count` são assinados pelo mesmo
    motivo — uma raiz que não diz QUANTAS folhas cobria nem ONDE não ancora nada.
    """
    if kind not in ANCHOR_FIELDS:
        raise ValueError(f"tipo de âncora desconhecido: {kind}")
    partes = [DOMAIN, kind.encode(), key_id.encode()]
    for nome in ANCHOR_FIELDS[kind]:
        valor = campos.get(nome)
        partes.append(nome.encode())
        partes.append(b"" if valor is None else str(valor).encode())
    return SEP.join(partes)


def keygen(force=False):
    """Gera o par de chaves. A privada nunca entra no repositório nem no banco."""
    KEY_DIR.mkdir(parents=True, exist_ok=True)
    if PRIV.exists() and not force:
        return PUB.read_text().strip()

    semente = os.urandom(32)
    if BACKEND == "cryptography":
        sk = Ed25519PrivateKey.from_private_bytes(semente)
        publica = sk.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw)
    else:
        publica = ed25519_ref.secret_to_public(semente)

    PRIV.write_bytes(semente)
    PRIV.chmod(0o600)
    PUB.write_text(publica.hex() + "\n")
    return publica.hex()


def load_private():
    if not PRIV.exists():
        raise SystemExit("chave privada ausente — rodar `make keygen`")
    return PRIV.read_bytes()


def load_public():
    if not PUB.exists():
        raise SystemExit("chave pública ausente — rodar `make keygen`")
    return bytes.fromhex(PUB.read_text().strip())


def key_id(public=None):
    """Identificador curto da chave, para que a âncora diga QUEM assinou."""
    return (public or load_public()).hex()[:16]


def sign(msg, secret=None):
    secret = secret or load_private()
    if BACKEND == "cryptography":
        return Ed25519PrivateKey.from_private_bytes(secret).sign(msg)
    return ed25519_ref.sign(secret, msg)


def verify(msg, signature, public=None):
    public = public or load_public()
    if BACKEND == "cryptography":
        try:
            Ed25519PublicKey.from_public_bytes(public).verify(signature, msg)
            return True
        except Exception:
            return False
    return ed25519_ref.verify(public, msg, signature)
