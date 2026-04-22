"""
Envelope digital híbrido — combinação de criptografia simétrica, assimétrica
e assinatura digital. Resolve simultaneamente os Cenários 1, 2 e 4.

Fluxo de ENVIO (remetente → destinatário):
    1. Gera chave AES-256 aleatória (efêmera, válida só para este envio)
    2. Cifra o documento com AES-256-GCM   (confidencialidade — Cenário 1)
    3. Cifra a chave AES com RSA-OAEP 4096
       usando a chave pública do destinatário  (troca de chaves — Cenário 4)
    4. Assina o HASH do documento com RSA-PSS
       usando a chave privada do remetente    (autoria/integridade — Cenário 2)
    5. Monta um envelope JSON com todos os artefatos

Fluxo de RECEBIMENTO:
    1. Abre o envelope
    2. Decifra a chave AES com sua chave privada RSA
    3. Decifra o documento com AES-256-GCM
       (a tag GCM já detecta adulteração do ciphertext)
    4. Verifica a assinatura com a chave pública do remetente
       (se válida: documento é autêntico e veio do remetente declarado)
"""

import json
from pathlib import Path
from base64 import b64encode, b64decode

from simetrica import cifrar, decifrar, gerar_chave_aes, PacoteSimetrico
from assimetrica import cifrar_chave, decifrar_chave
from assinatura import assinar, verificar


def criar_envelope(
    documento: bytes,
    remetente: str,
    chave_privada_remetente,
    chave_publica_destinatario,
) -> dict:
    """
    Empacota `documento` em um envelope digital híbrido pronto para transmissão.
    """
    # 1. Chave AES efêmera
    chave_aes = gerar_chave_aes()

    # 2. Cifra o documento (AAD amarra o remetente ao ciphertext)
    aad = remetente.encode()
    pacote = cifrar(documento, chave_aes, dados_autenticados=aad)

    # 3. Cifra a chave AES para o destinatário
    chave_aes_cifrada = cifrar_chave(chave_aes, chave_publica_destinatario)

    # 4. Assina o documento original (não o ciphertext — é o conteúdo que importa)
    assinatura = assinar(documento, chave_privada_remetente)

    return {
        "remetente": remetente,
        "nonce": b64encode(pacote.nonce).decode(),
        "ciphertext": b64encode(pacote.ciphertext).decode(),
        "chave_aes_cifrada": b64encode(chave_aes_cifrada).decode(),
        "assinatura": b64encode(assinatura).decode(),
    }


def abrir_envelope(
    envelope: dict,
    chave_privada_destinatario,
    chave_publica_remetente,
) -> tuple[bytes, bool]:
    """
    Abre o envelope. Retorna (documento, assinatura_valida).
    Levanta exceção se a tag AES-GCM não conferir (adulteração do ciphertext).
    """
    # 1. Recupera a chave AES
    chave_aes = decifrar_chave(b64decode(envelope["chave_aes_cifrada"]), chave_privada_destinatario)

    # 2. Decifra o documento (o AAD precisa ser o mesmo usado na cifra)
    aad = envelope["remetente"].encode()
    pacote = PacoteSimetrico(
        nonce=b64decode(envelope["nonce"]),
        ciphertext=b64decode(envelope["ciphertext"]),
    )
    documento = decifrar(pacote, chave_aes, dados_autenticados=aad)

    # 3. Verifica a assinatura
    assinatura_valida = verificar(
        documento,
        b64decode(envelope["assinatura"]),
        chave_publica_remetente,
    )

    return documento, assinatura_valida


def salvar_envelope(envelope: dict, caminho: Path) -> None:
    caminho.write_text(json.dumps(envelope, indent=2))


def carregar_envelope(caminho: Path) -> dict:
    return json.loads(caminho.read_text())
