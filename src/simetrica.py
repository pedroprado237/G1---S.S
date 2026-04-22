"""
Criptografia simétrica com AES-256-GCM.

Usada para proteger o CONTEÚDO dos documentos (Cenários 1 e 3).

Por que simétrica e não assimétrica para o conteúdo?
- RSA é ordens de magnitude mais lento que AES
- RSA-OAEP 4096 só cifra até ~446 bytes por operação
- AES processa gigabytes por segundo com segurança equivalente

Por que GCM e não CBC/ECB?
- GCM fornece confidencialidade E autenticidade (AEAD)
- Gera uma "tag" de autenticação que detecta qualquer alteração no ciphertext
- ECB nunca deve ser usado (vaza padrões); CBC não detecta adulteração sozinho
"""

import os
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


TAMANHO_CHAVE_AES = 32   # 32 bytes = 256 bits
TAMANHO_NONCE = 12       # 96 bits, tamanho recomendado para GCM


@dataclass
class PacoteSimetrico:
    """Representa um conteúdo cifrado com AES-GCM."""
    nonce: bytes
    ciphertext: bytes  # já inclui a tag de autenticação ao final (padrão do AESGCM)


def gerar_chave_aes() -> bytes:
    """Gera uma chave AES-256 aleatória (uso efêmero por sessão/documento)."""
    return AESGCM.generate_key(bit_length=256)


def cifrar(dados: bytes, chave: bytes, dados_autenticados: bytes | None = None) -> PacoteSimetrico:
    """
    Cifra `dados` com AES-256-GCM.

    `dados_autenticados` é o AAD (Additional Authenticated Data): não é cifrado,
    mas é autenticado junto com o ciphertext. Útil para amarrar metadados
    (ex.: identificador do remetente) à mensagem.
    """
    if len(chave) != TAMANHO_CHAVE_AES:
        raise ValueError("Chave AES deve ter 32 bytes (256 bits).")

    nonce = os.urandom(TAMANHO_NONCE)
    aesgcm = AESGCM(chave)
    ciphertext = aesgcm.encrypt(nonce, dados, dados_autenticados)
    return PacoteSimetrico(nonce=nonce, ciphertext=ciphertext)


def decifrar(pacote: PacoteSimetrico, chave: bytes, dados_autenticados: bytes | None = None) -> bytes:
    """
    Decifra um PacoteSimetrico. Levanta exceção se a tag de autenticação não
    conferir — ou seja, se alguém tiver adulterado o ciphertext.
    """
    aesgcm = AESGCM(chave)
    return aesgcm.decrypt(pacote.nonce, pacote.ciphertext, dados_autenticados)


if __name__ == "__main__":
    # Mini-teste local
    chave = gerar_chave_aes()
    pacote = cifrar(b"Dados salariais confidenciais do RH", chave)
    print(f"Nonce: {pacote.nonce.hex()}")
    print(f"Ciphertext: {pacote.ciphertext.hex()}")
    print(f"Recuperado: {decifrar(pacote, chave).decode()}")
