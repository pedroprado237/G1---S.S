"""
Assinatura digital com RSA-PSS + SHA-256.

Resolve o Cenário 2: garantir AUTORIA e INTEGRIDADE do documento.

Fluxo conceitual:
1. Calcula-se um hash (SHA-256) do documento — resumo único de tamanho fixo.
2. O remetente cifra esse hash com sua chave PRIVADA (isto é a assinatura).
3. O destinatário, com a chave PÚBLICA do remetente, "abre" a assinatura e
   obtém o hash original. Recalcula o hash do documento recebido e compara:
   - Se bater: documento íntegro e realmente enviado por aquele remetente
     (ninguém mais possui a chave privada).
   - Se não bater: o documento foi alterado OU a assinatura é falsa.

Por que PSS e não PKCS#1 v1.5?
- PSS (Probabilistic Signature Scheme) é o padrão moderno recomendado.
- Incorpora um "salt" aleatório: mesma mensagem gera assinaturas diferentes a
  cada execução, o que evita ataques determinísticos.
- PKCS#1 v1.5 ainda é usado mas é considerado legado.
"""

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidSignature


def _padding_pss():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def assinar(documento: bytes, chave_privada_remetente) -> bytes:
    """Gera uma assinatura digital do documento usando a chave privada do remetente."""
    return chave_privada_remetente.sign(
        documento,
        _padding_pss(),
        hashes.SHA256(),
    )


def verificar(documento: bytes, assinatura: bytes, chave_publica_remetente) -> bool:
    """
    Verifica se a `assinatura` corresponde ao `documento` e foi gerada pela
    chave privada do remetente identificado. Retorna True/False.
    """
    try:
        chave_publica_remetente.verify(
            assinatura,
            documento,
            _padding_pss(),
            hashes.SHA256(),
        )
        return True
    except InvalidSignature:
        return False
