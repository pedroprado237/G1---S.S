# Plano de Ação — G1 Segurança de Sistemas

**Disciplina:** Segurança de Sistemas
**Professor:** Fábio Castro
**Data:** 22/04/2026
**Tema:** Proteção de Informações em um Sistema Corporativo
**Stack:** Python 3 + biblioteca `cryptography` / RSA 4096 bits / AES-256-GCM / SHA-256

---

## Mapeamento dos Cenários do Enunciado

| Cenário | Problema | Técnica que resolve |
|---|---|---|
| 1 | Documentos trafegam em claro pela rede | Criptografia **simétrica** (AES-256-GCM) sobre o conteúdo |
| 2 | Sem garantia de autoria e integridade | **Assinatura digital** (RSA-PSS + SHA-256) |
| 3 | Arquivos expostos em caso de vazamento de disco | Criptografia **simétrica** em repouso (AES-256-GCM) |
| 4 | Troca manual de senhas é insegura | Criptografia **assimétrica** (RSA-OAEP 4096) para transportar a chave AES |

A solução final combina os três pilares em um **envelope digital híbrido** (AES + RSA + assinatura).

---

## Checklist de Implementação

### Fase 1 — Preparação do Ambiente
- [x] Criar estrutura de pastas: `src/`, `chaves/`, `documentos/`, `enviados/`, `recebidos/`, `armazenados/`
- [x] Criar `requirements.txt` com a lib `cryptography`
- [x] Documentar passo de instalação (`pip install -r requirements.txt`)
- [x] Criar arquivo `README.md` rápido explicando como rodar a demo

### Fase 2 — Módulo de Gerenciamento de Chaves RSA 4096
- [x] `gerar_chaves.py`: gerar par RSA 4096 bits
- [x] Salvar chave privada em PEM (com senha opcional para proteção em disco)
- [x] Salvar chave pública em PEM
- [x] Função auxiliar para carregar chaves do disco
- [x] Gerar pares para os setores: **RH**, **Jurídico**, **Financeiro**

### Fase 3 — Cenário 1: Proteção do Conteúdo em Trânsito (Simétrica)
- [x] Função `cifrar_aes(dados, chave)` usando AES-256-GCM (com nonce aleatório)
- [x] Função `decifrar_aes(ciphertext, chave, nonce, tag)`
- [x] Justificar no código e na Defesa: AES é rápido para grandes volumes, RSA seria inviável

### Fase 4 — Cenário 4: Troca Segura de Chaves (Assimétrica)
- [x] Função `cifrar_chave_rsa(chave_aes, chave_publica_destinatario)` usando RSA-OAEP com SHA-256
- [x] Função `decifrar_chave_rsa(chave_cifrada, chave_privada)` 
- [x] Demonstrar que o destinatário recupera a chave AES sem segredo pré-compartilhado

### Fase 5 — Cenário 2: Autoria e Integridade (Assinatura Digital)
- [x] Função `assinar(documento, chave_privada_remetente)` — RSA-PSS + SHA-256
- [x] Função `verificar_assinatura(documento, assinatura, chave_publica_remetente)`
- [x] Teste: alterar 1 byte do documento → verificação deve falhar

### Fase 6 — Cenário 3: Proteção em Repouso
- [x] Script que armazena documentos no "servidor" cifrados com AES-256-GCM
- [x] Uma chave mestra do servidor (também RSA para proteger quem acessa)
- [x] Função `salvar_cifrado(path, dados)` e `ler_cifrado(path)`

### Fase 7 — Solução Integrada (Envelope Digital Híbrido)
- [x] `enviar_documento.py` — fluxo do remetente:
  1. Ler documento original
  2. Gerar chave AES-256 aleatória (simétrica, efêmera)
  3. Cifrar documento com AES-256-GCM
  4. Assinar o documento (hash do original) com RSA-PSS privado do remetente
  5. Cifrar a chave AES com RSA-OAEP público do destinatário
  6. Empacotar em um envelope (JSON/binário) contendo: documento cifrado, chave AES cifrada, assinatura, nonce, tag, identificação do remetente
- [x] `receber_documento.py` — fluxo do destinatário:
  1. Abrir o envelope
  2. Decifrar a chave AES com RSA privado do destinatário
  3. Decifrar o documento com AES-256-GCM
  4. Verificar assinatura com RSA público do remetente
  5. Se assinatura válida → documento é autêntico e íntegro

### Fase 8 — Demonstração / Testes
- [x] `demo.py` — script único que roda end-to-end:
  - Gera chaves dos 3 setores
  - RH envia contrato para Jurídico (cenários 1, 2, 4 juntos)
  - Jurídico recebe, decifra, valida assinatura
  - Financeiro armazena folha de pagamento cifrada em repouso (cenário 3)
  - Demonstra falha de verificação se o envelope for adulterado
- [x] Criar documento de exemplo em `documentos/contrato.txt`
- [x] Testes de falha: chave errada, assinatura corrompida, arquivo alterado

### Fase 9 — Documentação Final
- [x] Criar `Defesa.md` com:
  - Fundamentação teórica (simétrica, assimétrica, hash, assinatura)
  - Justificativa de cada escolha (AES-GCM, RSA-OAEP, RSA-PSS, SHA-256, 4096 bits)
  - Explicação linha a linha dos códigos principais
  - Diagrama/pseudofluxo do envelope digital
  - Mapeamento direto de cada cenário → código que o resolve
  - Limitações e possíveis melhorias (PKI, HSM, rotação de chaves)

---

## Referências em uso
- Material: `SS#aula01.pptx`, `SS#aula02.pptx`, `SS#aula03.pptx` (slides da disciplina)
- Biblioteca: `cryptography` (padrão de facto para cripto moderna em Python)
- Algoritmos: AES-256-GCM, RSA-4096 (OAEP e PSS), SHA-256

## Legenda
- [x] pendente
- [x] concluído
