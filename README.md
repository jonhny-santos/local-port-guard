<div align="center">

# 🛡️ Local Exposure & Port Guard

**Monitor Multiplataforma de Superfície de Ataque Local & Threat Intelligence**

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20%7C%20Linux-0F172A?style=for-the-badge&logo=windows&logoColor=white)](#como-executar)
[![Blue Team](https://img.shields.io/badge/Focus-Blue%20Team%20%26%20DFIR-10B981?style=for-the-badge)](#funcionalidades)
[![License: MIT](https://img.shields.io/badge/License-MIT-F59E0B?style=for-the-badge)](LICENSE)

*Mapeie sockets ativos, valide assinaturas digitais e hashes SHA-256, consulte reputação em tempo real (AbuseIPDB & VirusTotal) e aplique contenção imediata no Firewall.*

[Funcionalidades](#-funcionalidades) • [Arquitetura](#️-matriz-de-detecção-e-resposta) • [Como Executar](#-como-executar) • [Modo CLI](#-modo-cli-headless) • [Autor](#-autor)

</div>

---

## 🎯 Visão Geral

O **Local Exposure & Port Guard** é um utilitário portátil de resposta a incidentes (*Blue Team*) desenvolvido em Python (`Tkinter`) sem dependências externas obrigatórias. Ele oferece visibilidade imediata sobre o que está exposto na rede da estação ou servidor local, correlacionando conexões ativas aos executáveis reais no disco e permitindo ações de contenção com um clique.

> [!NOTE]
> **Zero Dependências Externas:** Construído exclusivamente sobre a biblioteca padrão do Python (`socket`, `hashlib`, `urllib`, `subprocess`, `tkinter`), facilitando a auditoria do código e o empacotamento em binário único (`port_guard.exe`).

---

## 🚀 Funcionalidades

| Módulo | Descrição Técnica |
| :--- | :--- |
| **🔎 Mapeamento de Sockets** | Correlaciona portas em escuta (`LISTENING`) e conexões ativas (`ESTABLISHED`) ao `PID`, nome do processo, caminho completo do binário, assinatura digital (*Authenticode*) e hash **SHA-256**. |
| **🚦 Classificação de Risco** | Destaca automaticamente portas críticas expostas em `0.0.0.0` / `::` (SMB `445`, RDP `3389`, WinRM `5985`, Telnet `23`, Redis `6379`), binários não assinados ou rodando em `/tmp` e conexões com IPs externos públicos. |
| **🌐 Threat Intelligence** | Consulta reputação de IPs remotos via **AbuseIPDB** e análise de hashes SHA-256 via **VirusTotal** diretamente na janela de inspeção forense. |
| **🧱 Contenção Imediata** | Cria regras de bloqueio (Entrada/Saída) por IP ou por caminho de executável no **Windows Firewall** / `iptables` e permite encerrar processos suspeitos por `PID`. |
| **📊 Evidências & CLI** | Modo silencioso (`--scan`) para automação em terminal e exportação de relatórios estruturados em **JSON** e **HTML**. |

---

## ⚙️ Matriz de Detecção e Resposta

| Capacidade | Windows 11 / Server | Linux (Ubuntu / Debian) |
| :--- | :--- | :--- |
| **Coleta de Sockets & PIDs** | `netstat -ano` + `Get-CimInstance Win32_Process` | `ss -tunap` + leitura de `/proc/<pid>/exe` |
| **Verificação de Integridade** | `Get-AuthenticodeSignature` + SHA-256 | Detecção de execução em `/tmp`, `/dev/shm` + SHA-256 |
| **Bloqueio de IP Remoto** | `New-NetFirewallRule` (Inbound & Outbound) | `iptables -A OUTPUT -j DROP` |
| **Bloqueio por Aplicativo** | `New-NetFirewallRule -Program` | Encerramento direto (`kill -9`) |

---

## 💻 Como Executar

> [!IMPORTANT]
> Execute a ferramenta com privilégios elevados (**Administrador** no Windows ou **`sudo`** no Linux) para permitir a leitura completa de todos os caminhos de processos do sistema e a criação de regras no Firewall.

### 🪟 Windows

1. Certifique-se de ter o **Python 3.10+** instalado (ou baixe o binário pronto `port_guard.exe` na aba **[Releases](../../releases)**).
2. Abra o **PowerShell** ou **Terminal** como **Administrador** e execute:

```powershell
python port_guard.py
```

### 🐧 Linux

1. Certifique-se de ter o **Python 3.10+** e o pacote `python3-tk` instalados:

```bash
sudo apt update && sudo apt install -y python3-tk
```

2. Execute com `sudo -E` para preservar o ambiente gráfico:

```bash
sudo -E python3 port_guard.py
```

---

## ⚡ Modo CLI (Headless)

Ideal para varreduras rápidas em servidores sem interface gráfica, rotinas agendadas ou coleta automatizada de evidências:

```powershell
python port_guard.py --scan --json exposicao_local.json
```

---

## 🔑 Configuração de Threat Intelligence (Opcional)

Para habilitar as consultas de reputação na janela de inspeção forense:

1. Clique no botão **`🔑 Configurar APIs (AbuseIPDB / VT)`** no canto superior direito da interface.
2. Insira suas chaves gratuitas do [AbuseIPDB](https://www.abuseipdb.com/) e/ou [VirusTotal](https://www.virustotal.com/).
3. As credenciais são armazenadas localmente em `threat_intel_config.json` (ignorado automaticamente pelo `.gitignore`).

---

## 👨‍💻 Autor

Desenvolvido por **Jonhny Dias dos Santos** — Especialista em Segurança da Informação.

[![GitHub](https://img.shields.io/badge/GitHub-jonhny--santos-181717?style=flat-square&logo=github)](https://github.com/jonhny-santos)