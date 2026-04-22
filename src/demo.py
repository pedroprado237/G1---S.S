"""
Demonstração end-to-end dos 4 cenários da avaliação.

Executa:
    - Geração das chaves RSA 4096 para RH, Jurídico, Financeiro e Servidor
    - Cenário 1+2+4: RH envia um contrato assinado para o Jurídico (envelope)
    - Cenário 3: Financeiro armazena a folha de pagamento cifrada em repouso
    - Teste de falha 1: envelope adulterado após o envio
    - Teste de falha 2: assinatura forjada por remetente errado
"""

import sys
from pathlib import Path

# Força UTF-8 no stdout para o Windows aceitar caracteres acentuados e setas
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from gerar_chaves import (
    gerar_par_chaves, salvar_chave_privada, salvar_chave_publica,
    carregar_chave_privada, carregar_chave_publica,
    gerar_chaves_dos_setores, PASTA_CHAVES, SETORES,
)
from envelope import criar_envelope, abrir_envelope, salvar_envelope, carregar_envelope
from armazenamento import salvar_cifrado, ler_cifrado
from base64 import b64decode, b64encode


RAIZ = Path(__file__).resolve().parent.parent
PASTA_DOCS = RAIZ / "documentos"
PASTA_ENVIADOS = RAIZ / "enviados"
PASTA_RECEBIDOS = RAIZ / "recebidos"
PASTA_ARMAZENADOS = RAIZ / "armazenados"


def secao(titulo: str) -> None:
    print("\n" + "=" * 70)
    print(f"  {titulo}")
    print("=" * 70)


def preparar_chaves():
    secao("PREPARAÇÃO — Gerando chaves RSA-4096 para os setores e o servidor")
    gerar_chaves_dos_setores()

    # Par de chaves extra para o servidor (armazenamento em repouso)
    privada_srv, publica_srv = gerar_par_chaves()
    salvar_chave_privada(privada_srv, PASTA_CHAVES / "servidor_privada.pem")
    salvar_chave_publica(publica_srv, PASTA_CHAVES / "servidor_publica.pem")
    print("[OK] Par de chaves RSA-4096 gerado para: servidor")


def cenario_envio_rh_para_juridico():
    secao("CENÁRIOS 1+2+4 — RH envia contrato assinado para o Jurídico")

    documento = (PASTA_DOCS / "contrato.txt").read_bytes()

    chave_privada_rh = carregar_chave_privada(PASTA_CHAVES / "rh_privada.pem")
    chave_publica_juridico = carregar_chave_publica(PASTA_CHAVES / "juridico_publica.pem")

    envelope = criar_envelope(
        documento=documento,
        remetente="rh",
        chave_privada_remetente=chave_privada_rh,
        chave_publica_destinatario=chave_publica_juridico,
    )

    PASTA_ENVIADOS.mkdir(exist_ok=True)
    caminho_envelope = PASTA_ENVIADOS / "contrato_para_juridico.json"
    salvar_envelope(envelope, caminho_envelope)
    print(f"[RH] Envelope digital criado em: {caminho_envelope.name}")
    print(f"     - Documento cifrado com AES-256-GCM")
    print(f"     - Chave AES cifrada com RSA-OAEP-4096 (chave pública do Jurídico)")
    print(f"     - Assinatura RSA-PSS + SHA-256 com chave privada do RH")

    # Lado do Jurídico
    chave_privada_juridico = carregar_chave_privada(PASTA_CHAVES / "juridico_privada.pem")
    chave_publica_rh = carregar_chave_publica(PASTA_CHAVES / "rh_publica.pem")

    envelope_recebido = carregar_envelope(caminho_envelope)
    documento_recuperado, assinatura_ok = abrir_envelope(
        envelope=envelope_recebido,
        chave_privada_destinatario=chave_privada_juridico,
        chave_publica_remetente=chave_publica_rh,
    )

    PASTA_RECEBIDOS.mkdir(exist_ok=True)
    (PASTA_RECEBIDOS / "contrato_recebido.txt").write_bytes(documento_recuperado)

    print(f"\n[Jurídico] Envelope aberto com sucesso.")
    print(f"     - Assinatura válida? {assinatura_ok}")
    print(f"     - Conteúdo idêntico ao original? {documento_recuperado == documento}")
    print(f"     - Primeiras linhas do documento recebido:")
    for linha in documento_recuperado.decode().splitlines()[:3]:
        print(f"         {linha}")


def cenario_armazenamento_financeiro():
    secao("CENÁRIO 3 — Financeiro armazena folha de pagamento cifrada em repouso")

    folha = (PASTA_DOCS / "folha_pagamento.txt").read_bytes()
    chave_publica_servidor = carregar_chave_publica(PASTA_CHAVES / "servidor_publica.pem")

    PASTA_ARMAZENADOS.mkdir(exist_ok=True)
    caminho_cifrado = PASTA_ARMAZENADOS / "folha_pagamento.enc.json"
    salvar_cifrado(caminho_cifrado, folha, chave_publica_servidor)
    print(f"[Servidor] Arquivo salvo cifrado em: {caminho_cifrado.name}")
    print("     - Mesmo quem tiver acesso físico ao disco vê apenas bytes aleatórios.")

    # Acesso legítimo posterior
    chave_privada_servidor = carregar_chave_privada(PASTA_CHAVES / "servidor_privada.pem")
    conteudo = ler_cifrado(caminho_cifrado, chave_privada_servidor)
    print(f"\n[Servidor] Acesso autorizado recupera o conteúdo:")
    for linha in conteudo.decode().splitlines()[:3]:
        print(f"         {linha}")
    print(f"     - Conteúdo idêntico ao original? {conteudo == folha}")


def teste_falha_adulteracao():
    secao("TESTE DE FALHA 1 — Adulteração do ciphertext no meio do caminho")

    caminho = PASTA_ENVIADOS / "contrato_para_juridico.json"
    envelope = carregar_envelope(caminho)

    # Flipa 1 byte do ciphertext
    ciphertext = bytearray(b64decode(envelope["ciphertext"]))
    ciphertext[10] ^= 0x01
    envelope["ciphertext"] = b64encode(bytes(ciphertext)).decode()

    chave_privada_juridico = carregar_chave_privada(PASTA_CHAVES / "juridico_privada.pem")
    chave_publica_rh = carregar_chave_publica(PASTA_CHAVES / "rh_publica.pem")

    try:
        abrir_envelope(envelope, chave_privada_juridico, chave_publica_rh)
        print("[FALHA] A adulteração NÃO foi detectada. Algo está errado.")
    except Exception as e:
        print(f"[OK] Adulteração detectada pelo AES-GCM: {type(e).__name__}")
        print("     A tag de autenticação não confere → documento rejeitado.")


def teste_falha_assinatura_forjada():
    secao("TESTE DE FALHA 2 — Remetente falso tentando se passar pelo RH")

    documento = (PASTA_DOCS / "contrato.txt").read_bytes()

    # O impostor (Financeiro) tenta enviar um contrato "como se fosse RH"
    chave_privada_impostor = carregar_chave_privada(PASTA_CHAVES / "financeiro_privada.pem")
    chave_publica_juridico = carregar_chave_publica(PASTA_CHAVES / "juridico_publica.pem")

    envelope = criar_envelope(
        documento=documento,
        remetente="rh",  # mente sobre quem é
        chave_privada_remetente=chave_privada_impostor,  # mas assina com a chave do Financeiro
        chave_publica_destinatario=chave_publica_juridico,
    )

    chave_privada_juridico = carregar_chave_privada(PASTA_CHAVES / "juridico_privada.pem")
    chave_publica_rh = carregar_chave_publica(PASTA_CHAVES / "rh_publica.pem")

    _, assinatura_ok = abrir_envelope(envelope, chave_privada_juridico, chave_publica_rh)

    if assinatura_ok:
        print("[FALHA] Jurídico aceitou uma assinatura forjada. Algo está errado.")
    else:
        print("[OK] Jurídico detectou que a assinatura NÃO é do RH.")
        print("     A verificação com a chave pública do RH falhou como esperado.")


if __name__ == "__main__":
    preparar_chaves()
    cenario_envio_rh_para_juridico()
    cenario_armazenamento_financeiro()
    teste_falha_adulteracao()
    teste_falha_assinatura_forjada()
    print("\n" + "=" * 70)
    print("  DEMONSTRAÇÃO CONCLUÍDA")
    print("=" * 70)
