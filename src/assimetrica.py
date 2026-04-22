"""
Criptografia assimétrica RSA-OAEP 4096 bits.

Usada para resolver o problema da TROCA DE CHAVES (Cenário 4):
o remetente cifra a chave AES efêmera com a chave PÚBLICA do destinatário.
Só quem tem a chave PRIVADA correspondente consegue recuperar a chave AES.

Por que OAEP e não PKCS#1 v1.5?
- OAEP (Optimal Asymmetric Encryption Padding) é resistente a ataques de
  oráculo de padding que afetam o PKCS#1 v1.5.
- OAEP é o padding padrão moderno recomendado pelo NIST.
"""

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes


def _padding_oaep():
    """Padding OAEP com MGF1+SHA-256 e rótulo vazio — configuração padrão segura."""
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def cifrar_chave(chave_aes: bytes, chave_publica_destinatario) -> bytes:
    """
    Cifra a chave AES com a chave pública RSA do destinatário.

    Capacidade do RSA-OAEP-4096 com SHA-256: ~446 bytes.
    Como a chave AES tem apenas 32 bytes, cabe com folga.
    """
    return chave_publica_destinatario.encrypt(chave_aes, _padding_oaep())


def decifrar_chave(chave_cifrada: bytes, chave_privada_destinatario) -> bytes:
    """Recupera a chave AES usando a chave privada RSA do destinatário."""
    return chave_privada_destinatario.decrypt(chave_cifrada, _padding_oaep())
