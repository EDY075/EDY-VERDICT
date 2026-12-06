<p align="center">
  <img src="docs/assets/banner-edy-verdict.png" alt="EDY VERDICT — Windows Security Verification Workbench" width="100%">
</p>

<p align="center">
  <img alt="Windows 10/11" src="https://img.shields.io/badge/Windows-10%2F11-0078D4?style=flat-square">
  <img alt="Rust 1.98" src="https://img.shields.io/badge/Rust-1.98-000000?style=flat-square&logo=rust&logoColor=white">
  <img alt="Tauri 2.11" src="https://img.shields.io/badge/Tauri-2.11-24C8DB?style=flat-square&logo=tauri&logoColor=white">
  <img alt="React 19" src="https://img.shields.io/badge/React-19-149ECA?style=flat-square&logo=react&logoColor=white">
  <img alt="SQLite Local" src="https://img.shields.io/badge/SQLite-local-0F80CC?style=flat-square&logo=sqlite&logoColor=white">
  <a href="LICENSE"><img alt="License MIT" src="https://img.shields.io/badge/License-MIT-2EA44F?style=flat-square"></a>
  <img alt="Release 1.0.0-rc.1" src="https://img.shields.io/badge/Release-1.0.0--rc.1-F0A43C?style=flat-square">
</p>

<p align="center">
  <a href="#video-presentation">Demo & Vídeo</a> ·
  <a href="#product-tour">Product Tour</a> ·
  <a href="#architecture">Arquitetura e Fluxo</a> ·
  <a href="#build-from-source">Build</a> ·
  <a href="docs/README.md">Documentação</a>
</p>

---

# EDY VERDICT

Local-first Windows security verification workbench for repositories, files, binaries, installed applications, and passive URL analysis.

> **A bancada de verificação:** analisa um alvo autorizado por vez e devolve um veredicto com cobertura declarada, risco, confiança e proveniência — sem transformar ausência de checagem em falso positivo limpo.

---

## Video presentation

### Walkthrough em vídeo

https://github.com/user-attachments/assets/662263bc-f717-49e2-9feb-4368402be79f

### Interface em movimento

<p align="center">
  <img src="docs/assets/edy-verdict-tour.gif" alt="Tour visual do EDY VERDICT — Home, Repository Scan, Files, Apps, Web URL e Investigation" width="880">
</p>

---

## EDY security ecosystem — onde este projeto se encaixa

| Projeto | Pergunta que responde | Onde atua | Cadência | Saída principal |
| --- | --- | --- | --- | --- |
| [**EDY AppSec Workbench**](https://github.com/EDY075/edy-appsec-workbench) | Onde estão as falhas de código, acesso, cabeçalhos e CVEs? | Bancada Web + Cloudflare | Contínuo / Sob demanda | Grafo, `CVSS 3.1`, Relatórios e Frota `6/6` |
| [**EDY SIEM**](https://github.com/EDY075/EDYSIEM) | O que exige atenção agora, quem é o dono, qual o próximo passo? | Centro do SOC (servidor local) | Contínuo | Decision Queue, investigação, caso |
| [**EDY Shield**](https://github.com/EDY075/edy-shield) | Algum arquivo crítico mudou? | Endpoint (Windows/Linux/macOS) | Contínuo | Alerta de integridade + evento para o SIEM |
| [**EDY Sentinel**](https://github.com/EDY075/EDY-Sentinel) | Como está a postura deste host Windows? | Desktop Windows | Contínuo | Security Score explicável + detecções |
| **EDY VERDICT** | Este alvo (repo, arquivo, app, URL) é confiável? | Bancada Windows, alvo autorizado | Sob demanda | Veredicto com cobertura e proveniência |
| [**EDY RECON**](https://github.com/EDY075/EDY-RECON) | O que existe sobre este alvo fora da nossa rede? | Externo (OSINT) | Sob demanda | Relatório sanitizado de reconhecimento |

---

## Highlights

- **Repository Security** — dependency, secret, configuration, and repository-evidence contracts.
- **File & Binary Analysis** — bounded reads, identity binding, metadata, signatures, and optional engine evidence.
- **Installed Applications** — Windows inventory correlated with public vulnerability data.
- **Passive URL Analysis** — explicit authorization, SSRF defenses, redirect limits, DNS rebinding protection, and redaction.
- **Cross-Target Correlation** — cases and graphs that keep observation separate from interpretation.
- **Evidence-First Reporting** — local, redacted technical and investigation reports in PT-BR and English.
- **Local-First Privacy** — SQLite state remains on the device, with no telemetry or automatic support upload.

---

## Architecture

```mermaid
flowchart LR
  UI["React 19 UI (Hardened Tauri WebView2)"] -- "Typed Allowlisted IPC" --> CORE["Rust Shell & Domain Crates"]
  CORE --> AUTH["Authorization & Bounded Target Readers"]
  AUTH --> ANL["Analyzers: Repo · File/Binary · Apps · Passive URL"]
  ANL --> CORR["Correlation Graph & Provenance Engine"]
  CORR --> REP["Redacted Technical Reports (PT-BR / EN)"]
  CORE --> DB[("Local SQLite (Schema 8)")]
```

The frontend has no shell or filesystem capability. CSP, isolation, navigation validation, bounded readers, exact dependency locks, project-local toolchains, and manifest-bound engines form the primary trust boundaries.

Read the [security policy](SECURITY.md), [threat model](docs/security/THREAT_MODEL.md), and [privacy model](docs/legal/PRIVACY.md).

---

## Estrutura organizada do projeto

| Caminho | Responsabilidade |
| --- | --- |
| `apps/` | Frontend React 19 / TypeScript executado em WebView2 isolado |
| `crates/` | Shell Rust/Tauri, analisadores bounded, motor de correlação e SQLite |
| `scripts/` | Provisionamento local de toolchains (`rust`, `node`, `pnpm`), build e supply-chain |
| `docs/` | Arquitetura, ADRs, Threat Model, privacidade, avisos de terceiros, capturas e GIF |
| `packaging/` & `tools/` | Empacotamento Windows e utilitários auxiliares |
| `tests/` | Testes de arquitetura, contrato e E2E |

---

## Product tour

<table>
  <tr>
    <td width="50%"><strong>Repository analysis</strong><br><img src="docs/media/linkedin-post/02-repository-analysis.png" alt="Repository analysis"></td>
    <td width="50%"><strong>Files and binaries</strong><br><img src="docs/media/linkedin-post/03-files-binaries.png" alt="Files and binaries"></td>
  </tr>
  <tr>
    <td width="50%"><strong>Passive web analysis</strong><br><img src="docs/media/linkedin-post/04-web-investigation.png" alt="Passive web analysis"></td>
    <td width="50%"><strong>Evidence and remediation</strong><br><img src="docs/media/linkedin-post/05-evidence-remediation.png" alt="Evidence and remediation"></td>
  </tr>
</table>

<sub>All published captures use bounded synthetic fixtures and exclude real usernames, private paths, credentials, tokens, and machine identifiers.</sub>

---

## Build from source

Prerequisites: Windows 10 Pro 22H2 x64 build 19045 or later, Git, Visual Studio Build Tools with MSVC x64 and Windows SDK, WebView2 Evergreen Runtime, Rust `1.98.0`, Node.js `24.20.0`, and pnpm `11.25.0`.

```powershell
git clone https://github.com/EDY075/EDY-VERDICT.git
Set-Location EDY-VERDICT

# Review first: this provisions pinned project-local developer toolchains.
.\scripts\Provision-Toolchains.ps1

# Load process-local Rust, Node, pnpm and MSVC configuration.
. .\scripts\Enter-Project.ps1

pnpm install --frozen-lockfile --ignore-scripts
pnpm build
.\scripts\Invoke-ProjectRust.ps1 -Action WorkspaceTest
```

The supported public path for this candidate is **build from source**. Do not distribute a local unsigned installer as a release.

---

## Validation

- **16** architecture tests and **90** frontend tests.
- **302** active Rust tests (+ 4 intentionally ignored authorization/network tests).
- Clippy with warnings denied, `rustfmt`, TypeScript, ESLint, SQLite schema 8 persistence and E2E at `1366×768`, `1920×1080`, `2560×1440`.
- Detailed evidence: [docs/LEVEL_7_REPORT.md](docs/LEVEL_7_REPORT.md) and [docs/release-checklist.md](docs/release-checklist.md).

---

## Documentation

| Documento | O que você encontra |
| --- | --- |
| [docs/README.md](docs/README.md) | Índice central da documentação |
| [docs/architecture/foundation-contract.md](docs/architecture/foundation-contract.md) | Contratos e limites arquiteturais |
| [docs/security/THREAT_MODEL.md](docs/security/THREAT_MODEL.md) | Threat model completo |
| [docs/legal/PRIVACY.md](docs/legal/PRIVACY.md) | Política de privacidade local-first |
| [docs/legal/THIRD_PARTY_NOTICES.md](docs/legal/THIRD_PARTY_NOTICES.md) | Avisos de licença de terceiros |
| [docs/SUPPORT.md](docs/SUPPORT.md) | Guia de suporte |
| [docs/security/PUBLICATION_AUDIT.md](docs/security/PUBLICATION_AUDIT.md) | Auditoria de publicação |
| [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CHANGELOG.md](CHANGELOG.md) · [LICENSE](LICENSE) | Política de segurança, contribuição, histórico e licença MIT |
