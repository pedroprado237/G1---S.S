"""
Geração e gerenciamento de chaves RSA 4096 bits.

Cada setor da empresa (RH, Jurídico, Financeiro) possui um par de chaves:
- Chave privada: mantida em segredo pelo setor, usada para DECIFRAR mensagens
  recebidas e ASSINAR documentos enviados.
- Chave pública: distribuída livremente, usada por outros setores para CIFRAR
  mensagens destinadas ao setor e VERIFICAR assinaturas feitas por ele.

RSA 4096 foi escolhido por ser o tamanho recomendado atualmente para segurança
de longo prazo (equivalente a ~140 bits de força simétrica).
"""

from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization


TAMANHO_CHAVE = 4096
EXPOENTE_PUBLICO = 65537
SETORES = ["rh", "juridico", "financeiro"]

PASTA_CHAVES = Path(__file__).resolve().parent.parent / "chaves"


def gerar_par_chaves():
    """Gera um par (privada, pública) RSA de 4096 bits."""
    chave_privada = rsa.generate_private_key(
        public_exponent=EXPOENTE_PUBLICO,
        key_size=TAMANHO_CHAVE,
    )
    return chave_privada, chave_privada.public_key()


def salvar_chave_privada(chave_privada, caminho: Path, senha: bytes | None = None):
    """Salva a chave privada em PEM. Se `senha` for fornecida, cifra o arquivo."""
    algoritmo = (
        serialization.BestAvailableEncryption(senha)
        if senha
        else serialization.NoEncryption()
    )
    pem = chave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=algoritmo,
    )
    caminho.write_bytes(pem)


def salvar_chave_publica(chave_publica, caminho: Path):
    """Salva a chave pública em PEM."""
    pem = chave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    caminho.write_bytes(pem)


def carregar_chave_privada(caminho: Path, senha: bytes | None = None):
    return serialization.load_pem_private_key(caminho.read_bytes(), password=senha)


def carregar_chave_publica(caminho: Path):
    return serialization.load_pem_public_key(caminho.read_bytes())


def gerar_chaves_dos_setores():
    """Gera e persiste pares de chaves para todos os setores definidos."""
    PASTA_CHAVES.mkdir(parents=True, exist_ok=True)
    for setor in SETORES:
        privada, publica = gerar_par_chaves()
        salvar_chave_privada(privada, PASTA_CHAVES / f"{setor}_privada.pem")
        salvar_chave_publica(publica, PASTA_CHAVES / f"{setor}_publica.pem")
        print(f"[OK] Par de chaves RSA-{TAMANHO_CHAVE} gerado para setor: {setor}")


if __name__ == "__main__":
    gerar_chaves_dos_setores()
