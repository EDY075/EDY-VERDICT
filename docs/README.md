# Documentação — EDY VERDICT

Índice central dos documentos de arquitetura, segurança, ADRs, auditorias de release e mídia organizada:

## Segurança, Privacidade e Suporte

| Documento | Conteúdo |
| --- | --- |
| [Threat Model](security/THREAT_MODEL.md) | Limites de confiança, IPC tipado, leitores limitados e defesas SSRF |
| [Auditoria de Publicação](security/PUBLICATION_AUDIT.md) | Verificação de sigilo e higiene de release |
| [Privacidade](legal/PRIVACY.md) | Política de retenção local em SQLite e zero telemetria |
| [Avisos de Terceiros](legal/THIRD_PARTY_NOTICES.md) | Inventário de licenças Rust/Cargo e npm |
| [Suporte](SUPPORT.md) | Escopo suportado e canal de contato |
| [Política de Segurança](../SECURITY.md) | Divulgação responsável de vulnerabilidades |

## Arquitetura e Decisões (ADRs)

| Documento | Conteúdo |
| --- | --- |
| [Contrato Fundacional](architecture/foundation-contract.md) | Separação React/WebView2 vs Rust crates e contratos de provedores |
| [ADRs (`docs/adr/`)](adr/0001-platform-stack.md) | Decisões arquiteturais registradas da plataforma |
| [Relatório Nível 7](LEVEL_7_REPORT.md) | Evidências finais de validação e testes |
| [Release Checklist](release-checklist.md) | Critérios de aceite da Release Candidate |
| [Instruções para Agentes](AGENTS.md) | Diretrizes operacionais do repositório |
| [Kit de Divulgação & Capturas](media/linkedin-post/POST-PTBR.md) | Capturas e textos organizados fora da raiz |
