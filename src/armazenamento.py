"""
Proteção de arquivos em repouso no servidor (Cenário 3).

Cenário: mesmo que um atacante consiga acesso direto ao disco do servidor,
ele não deve conseguir ler o conteúdo dos documentos.

Estratégia adotada:
- Cada documento é cifrado com uma chave AES-256 aleatória (chave do
  documento).
- Essa chave é então cifrada com a chave PÚBLICA RSA do "servidor" (uma
  entidade com par de chaves próprio). A chave privada do servidor fica em
  local protegido (em produção: HSM, cofre de chaves, KMS).
- No disco ficam apenas: nonce, ciphertext do documento e chave AES cifrada
  com RSA. Nenhum segredo em claro.

Assim, o formato em repouso é um envelope análogo ao de transmissão, só que
destinado ao próprio servidor.
"""

import json
from pathlib import Path
from base64 import b64encode, b64decode

from simetrica import cifrar, decifrar, gerar_chave_aes, PacoteSimetrico
from assimetrica import cifrar_chave, decifrar_chave


def salvar_cifrado(caminho: Path, dados: bytes, chave_publica_servidor) -> None:
    """Cifra `dados` e salva em `caminho` no formato de envelope JSON."""
    chave_aes = gerar_chave_aes()
    pacote = cifrar(dados, chave_aes)
    chave_aes_cifrada = cifrar_chave(chave_aes, chave_publica_servidor)

    envelope = {
        "nonce": b64encode(pacote.nonce).decode(),
        "ciphertext": b64encode(pacote.ciphertext).decode(),
        "chave_aes_cifrada": b64encode(chave_aes_cifrada).decode(),
    }
    caminho.write_text(json.dumps(envelope, indent=2))


def ler_cifrado(caminho: Path, chave_privada_servidor) -> bytes:
    """Lê um arquivo cifrado em repouso e retorna o conteúdo em claro."""
    envelope = json.loads(caminho.read_text())
    chave_aes = decifrar_chave(b64decode(envelope["chave_aes_cifrada"]), chave_privada_servidor)
    pacote = PacoteSimetrico(
        nonce=b64decode(envelope["nonce"]),
        ciphertext=b64decode(envelope["ciphertext"]),
    )
    return decifrar(pacote, chave_aes)
