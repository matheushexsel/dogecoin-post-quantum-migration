# Proposta de migração pós-quântica para a Dogecoin

**Proposta aberta e independente para tornar a Dogecoin (DOGE) resistente a computadores quânticos: modelo de ameaças, assinatura híbrida pós-quântica, plano de migração em fases e calculadora de custos.**

> **Status: rascunho não oficial da comunidade.** Este repositório não tem vínculo com a Dogecoin Foundation nem com os desenvolvedores do Dogecoin Core, e não foi revisado por eles. Foi redigido com auxílio de IA e não passou por auditoria de criptógrafos. Não é recomendação de investimento.

🇺🇸 [Read in English](README.md)

## Por que isso existe

Em 2 de dezembro de 2026, a NSA pediu que operadores de sistemas de segurança nacional dos EUA acelerassem a migração para criptografia pós-quântica, citando descobertas divulgadas por empresas de IA. Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI e Oracle apoiaram a orientação. Segundo a imprensa, a NSA afirmou que não há ameaça imediata nem generalizada e não disse quais algoritmos foram afetados. Veja em [docs/sources.md](docs/sources.md) o que está confirmado.

A Dogecoin protege todas as moedas com ECDSA na curva secp256k1, o tipo de criptografia que um computador quântico grande quebraria com o algoritmo de Shor. Entre as maiores criptomoedas, é onde uma proposta externa ajuda mais:

- **Não há roteiro publicado.** Bitcoin tem os rascunhos BIP-360 e BIP-361; Ethereum, XRP Ledger e Solana têm metas com data. A Dogecoin tem um protótipo experimental e nenhum cronograma.
- **O protótipo não protege os fundos.** O experimento de 2026 anexa uma prova pós-quântica via `OP_RETURN`, mas o consenso continua aceitando só a assinatura ECDSA.
- **O protótipo depende de reticulados.** Falcon-512 e Dilithium2 são baseados em reticulados, justamente a área que, segundo a imprensa, parte da nova pesquisa com IA estuda. Nenhum ataque prático foi mostrado, mas apostar em uma única família ficou mais difícil de justificar.
- **Não dá para copiar o Bitcoin.** O BIP-360 depende de SegWit e Taproot, que a Dogecoin não ativou.

## O que é proposto

1. **Agora, sem mudar o consenso:** parar de reutilizar endereços, parar de criar saídas pay-to-public-key e publicar um relatório das moedas com chave pública já exposta.
2. **Soft fork com novo tipo de saída (P2QH):** cada gasto exige uma assinatura ECDSA **e** uma assinatura pós-quântica; os fundos continuam seguros se uma das duas resistir.
3. **Padrão baseado em hash, reticulado opcional:** SLH-DSA (FIPS 205) como padrão conservador e ML-DSA (FIPS 204) como opção menor. Um algoritmo pode ser desativado depois sem mover moedas.
4. **Aposentadoria do legado:** após um prazo longo e anunciado, restringir gastos só com ECDSA, com um caminho de resgate para moedas cuja chave pública nunca foi revelada.

## Documentos (em inglês)

- [Modelo de ameaças](docs/threat-model.md)
- [Proposta P2QH](docs/proposal-p2qh.md)
- [Plano de migração](docs/migration-plan.md)
- [Perguntas frequentes: a Dogecoin é segura contra computadores quânticos?](docs/faq.md)
- [Fontes e níveis de confiança](docs/sources.md)

## Quanto custa

Um pagamento simples passa de cerca de 226 bytes para 8,2 kB com SLH-DSA-128s ou 4,1 kB com ML-DSA-44. Com blocos de 1 MB por minuto, isso significa cerca de 2 a 4 transações por segundo. A tabela completa está no [README em inglês](README.md#what-it-costs) e é gerada por `tools/pq_tx_cost.py`.

Palavras-chave: Dogecoin resistente a computação quântica, criptografia pós-quântica Dogecoin, DOGE computador quântico, Dogecoin é segura, alerta NSA criptografia 2026.
