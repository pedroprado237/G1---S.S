# G1 — Segurança de Sistemas

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![AES](https://img.shields.io/badge/AES--256--GCM-simétrica-green)
![RSA](https://img.shields.io/badge/RSA--4096-assimétrica-orange)
![Signature](https://img.shields.io/badge/RSA--PSS%20%2B%20SHA--256-assinatura-purple)

Solução para a **Avaliação de Grau 1** da disciplina de Segurança de Sistemas — Prof. Fábio Castro.

Implementa um sistema de troca segura de documentos entre setores corporativos (RH, Jurídico, Financeiro) combinando **criptografia simétrica**, **criptografia assimétrica** e **assinatura digital** em um **envelope digital híbrido**.

---

## Cenários atendidos

| # | Problema | Técnica |
|---|---|---|
| 1 | Documentos trafegam sem proteção pela rede | AES-256-GCM |
| 2 | Sem garantia de autoria e integridade | RSA-PSS + SHA-256 |
| 3 | Arquivos em repouso expostos a vazamentos | AES-256-GCM + RSA-OAEP |
| 4 | Troca manual de chaves é insegura | RSA-OAEP 4096 |

---

## Estrutura

```
G1 - Seguranca/
├── README.md              # este arquivo
├── requirements.txt
├── .gitignore
├── docs/
│   ├── PlanoAcao.md       # checklist de execução
│   └── Defesa.md          # defesa técnica detalhada
├── material/
│   └── enunciado.pdf      # enunciado original da avaliação
├── src/
│   ├── gerar_chaves.py    # geração de chaves RSA 4096
│   ├── simetrica.py       # AES-256-GCM
│   ├── assimetrica.py     # RSA-OAEP (troca de chaves)
│   ├── assinatura.py      # RSA-PSS + SHA-256
│   ├── armazenamento.py   # cifra em repouso
│   ├── envelope.py        # envelope híbrido integrado
│   └── demo.py            # demonstração end-to-end
└── documentos/            # documentos-exemplo (fixtures)
    ├── contrato.txt
    └── folha_pagamento.txt
```

Pastas criadas em tempo de execução (ignoradas pelo Git):
- `chaves/` — pares RSA PEM gerados pela demo
- `enviados/` — envelopes digitais prontos para transmissão
- `recebidos/` — documentos decifrados pelo destinatário
- `armazenados/` — arquivos cifrados em repouso

---

## Instalação

Requer **Python 3.10 ou superior**.

```bash
pip install -r requirements.txt
```

## Execução

```bash
python src/demo.py
```

A demo executa em sequência:
1. Geração dos pares RSA-4096 dos setores e do servidor
2. **Cenários 1+2+4** — RH envia contrato assinado para o Jurídico
3. **Cenário 3** — Financeiro armazena folha de pagamento cifrada em repouso
4. **Teste de falha 1** — adulteração do ciphertext é detectada pelo AES-GCM
5. **Teste de falha 2** — tentativa de impersonificação é detectada pela verificação RSA-PSS

---

## Documentação

- [`docs/PlanoAcao.md`](docs/PlanoAcao.md) — checklist completo de implementação
- [`docs/Defesa.md`](docs/Defesa.md) — defesa técnica detalhada (fundamentação, decisões, diagramas e respostas às perguntas da banca)
- [`material/enunciado.pdf`](material/enunciado.pdf) — enunciado original da avaliação

---

## Tecnologias

- **Python 3** + biblioteca [`cryptography`](https://cryptography.io/)
- **AES-256-GCM** (modo AEAD, NIST SP 800-38D)
- **RSA-4096** com padding **OAEP** (cifra) e **PSS** (assinatura) — RFC 8017
- **SHA-256** — NIST FIPS 180-4
