"""Verificador externo do log criptográfico.

Roda FORA do banco e conhece apenas as raízes assinadas (results/anchors/) e a
chave pública (keys/checkpoint_ed25519.pub). Não confia em nenhum hash, raiz ou
assinatura armazenados no SGBD: recomputa tudo a partir do conteúdo das entradas.

É este pacote que realiza a fase t_att da recuperação verificável — a atestação
de que o estado restaurado é o prefixo comprometido antes da adulteração.
"""
