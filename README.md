\# Local Exposure \& Port Guard



Monitor multiplataforma (\*\*Windows\*\* e \*\*Linux\*\*) de superfície de ataque local e inteligência de ameaças (\*Threat Intelligence\*) desenvolvido em Python (`Tkinter`), projetado para mapear sockets ativos, identificar processos expostos, verificar assinaturas digitais e hashes \*\*SHA-256\*\*, e aplicar ações imediatas de contenção no Firewall.



\## Funcionalidades



\- \*\*Mapeamento Completo de Sockets \& Processos:\*\* Correlaciona portas em escuta (`LISTENING`) e conexões ativas (`ESTABLISHED`) ao PID, nome do processo, caminho completo do executável, status de assinatura digital (\*Authenticode\* no Windows) e hash \*\*SHA-256\*\*.

\- \*\*Classificação Automática de Risco:\*\* Destaca portas críticas expostas em `0.0.0.0` / `::` (SMB 445, RDP 3389, WinRM 5985, Telnet 23, Redis 6379, etc.), binários sem assinatura válida ou executados em diretórios temporários (`/tmp`, `/dev/shm`) e conexões com IPs externos públicos.

\- \*\*Integração com Threat Intelligence:\*\* Consulta reputação de IPs remotos via \*\*AbuseIPDB\*\* e análise de hashes SHA-256 via \*\*VirusTotal\*\* diretamente na janela de inspeção forense.

\- \*\*Contenção \& Resposta Imediata (Blue Team):\*\*

&#x20; - Bloqueio de IP remoto (Entrada e Saída) no Windows Firewall (`New-NetFirewallRule`) ou `iptables`.

&#x20; - Bloqueio de saída por caminho de executável no Windows Firewall.

&#x20; - Encerramento forçado de processos suspeitos por PID.

\- \*\*Modo CLI (\*Headless\*) \& Relatórios:\*\* Execução via linha de comando (`--scan`) e exportação de evidências em \*\*JSON\*\* e \*\*HTML\*\*.



\## Como Executar



\### Windows

1\. Certifique-se de ter o \*\*Python 3.10+\*\* instalado (ou baixe o executável `port\_guard.exe` na aba \*\*Releases\*\*).

2\. Abra o PowerShell ou Terminal como \*\*Administrador\*\* e execute:



```powershell

python port\_guard.py

```



\### Linux

1\. Certifique-se de ter o \*\*Python 3.10+\*\* e o `python3-tk` instalados.

2\. Execute com privilégios de administrador (`sudo`) para ler todos os PIDs e aplicar regras de bloqueio:



```bash

sudo -E python3 port\_guard.py

```



\### Modo CLI (Headless)

Para varreduras rápidas em terminal ou automação:



```powershell

python port\_guard.py --scan --json exposicao\_local.json

```



\## Autor



Desenvolvido por \*\*Jonhny Dias dos Santos\*\* — Especialista em Segurança da Informação.

