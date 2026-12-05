import argparse
import datetime
import hashlib
import ipaddress
import json
import os
import platform
import re
import subprocess
import sys
import threading
import tkinter as tk
import urllib.error
import urllib.parse
import urllib.request
from tkinter import filedialog, messagebox, simpledialog, ttk

SISTEMA = platform.system()

PORTAS_ALTO_RISCO = {
    21: "FTP (Texto Claro)",
    22: "SSH",
    23: "Telnet (Inseguro)",
    135: "RPC Endpoint Mapper",
    139: "NetBIOS Session",
    445: "SMB / Compartilhamento",
    1433: "SQL Server",
    3306: "MySQL / MariaDB",
    3389: "RDP (Área de Trabalho Remota)",
    4444: "Metasploit / Reverse Shell Padrão",
    5900: "VNC",
    5985: "WinRM HTTP",
    6379: "Redis",
}


def diretorio_base():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def caminho_recurso(relativo):
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass and os.path.exists(os.path.join(meipass, relativo)):
        return os.path.join(meipass, relativo)
    return os.path.join(diretorio_base(), relativo)


def executar_comando(cmd):
    kwargs = {"capture_output": True, "text": True, "encoding": "utf-8", "errors": "ignore"}
    if SISTEMA == "Windows":
        kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
    return subprocess.run(cmd, **kwargs)


def run_ps(script):
    res = executar_comando(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
    return res.returncode, res.stdout.strip(), res.stderr.strip()


def calcular_sha256(caminho):
    if not caminho or not os.path.isfile(caminho):
        return "N/A"
    try:
        h = hashlib.sha256()
        with open(caminho, "rb") as f:
            for bloco in iter(lambda: f.read(65536), b""):
                h.update(bloco)
        return h.hexdigest()
    except Exception:
        return "Acesso Negado"


def ip_externo_publico(ip_str):
    if not ip_str or ip_str in ("0.0.0.0", "::", "*", "127.0.0.1", "::1"):
        return False
    limpo = ip_str.strip("[]")
    try:
        obj = ipaddress.ip_address(limpo)
        return not (obj.is_private or obj.is_loopback or obj.is_link_local or obj.is_multicast or obj.is_unspecified)
    except ValueError:
        return False


def extrair_ip_porta(endpoint):
    endpoint = endpoint.strip()
    if endpoint.startswith("["):
        m = re.match(r"^\[([^\]]+)\]:(\d+|\*)$", endpoint)
        if m:
            return m.group(1), m.group(2)
    if ":" in endpoint:
        partes = endpoint.rsplit(":", 1)
        return partes[0], partes[1]
    return endpoint, "0"


# ==============================================================================
# COLETOR DE SOCKETS & PROCESSOS (WINDOWS & LINUX)
# ==============================================================================
def coletar_conexoes_windows():
    # Mapeia PID -> Nome, Caminho e Assinatura Digital em uma única chamada PowerShell
    ps_procs = (
        "Get-CimInstance Win32_Process | ForEach-Object { "
        "$sig = 'N/A'; "
        "if ($_.ExecutablePath -and (Test-Path $_.ExecutablePath)) { "
        "  $sig = (Get-AuthenticodeSignature $_.ExecutablePath -ErrorAction SilentlyContinue).Status "
        "}; "
        "[PSCustomObject]@{PID=$_.ProcessId; Name=$_.Name; Path=$_.ExecutablePath; Sig=$sig} "
        "} | ConvertTo-Json -Compress"
    )
    _, out_procs, _ = run_ps(ps_procs)
    mapa_procs = {}
    try:
        lista = json.loads(out_procs) if out_procs else []
        if isinstance(lista, dict):
            lista = [lista]
        for p in lista:
            mapa_procs[str(p.get("PID"))] = {
                "nome": p.get("Name") or "Desconhecido",
                "caminho": p.get("Path") or "",
                "assinatura": str(p.get("Sig") or "N/A"),
            }
    except Exception:
        pass

    res_net = executar_comando(["netstat", "-ano"])
    conexoes = []
    cache_hash = {}

    for linha in res_net.stdout.splitlines():
        partes = linha.split()
        if len(partes) < 4 or partes[0] not in ("TCP", "UDP"):
            continue

        proto = partes[0]
        local_ep = partes[1]
        remoto_ep = partes[2]
        estado = partes[3] if proto == "TCP" else "LISTEN/UDP"
        pid = partes[4] if proto == "TCP" and len(partes) >= 5 else partes[3]

        if estado not in ("LISTENING", "ESTABLISHED", "LISTEN/UDP"):
            continue

        ip_local, porta_local = extrair_ip_porta(local_ep)
        ip_remoto, porta_remoto = extrair_ip_porta(remoto_ep)

        info_proc = mapa_procs.get(pid, {"nome": f"PID {pid}", "caminho": "", "assinatura": "N/A"})
        caminho = info_proc["caminho"]
        if caminho not in cache_hash:
            cache_hash[caminho] = calcular_sha256(caminho)

        conexoes.append(
            {
                "proto": proto,
                "estado": estado,
                "ip_local": ip_local,
                "porta_local": porta_local,
                "ip_remoto": ip_remoto,
                "porta_remoto": porta_remoto,
                "pid": pid,
                "processo": info_proc["nome"],
                "caminho": caminho,
                "assinatura": info_proc["assinatura"],
                "sha256": cache_hash[caminho],
            }
        )
    return conexoes


def coletar_conexoes_linux():
    res = executar_comando(["ss", "-tunap"])
    conexoes = []
    cache_hash = {}

    for linha in res.stdout.splitlines()[1:]:
        partes = linha.split()
        if len(partes) < 5:
            continue
        proto = partes[0].upper()
        estado = partes[1]
        if estado not in ("LISTEN", "ESTAB", "UNCONN"):
            continue

        ip_local, porta_local = extrair_ip_porta(partes[4])
        ip_remoto, porta_remoto = extrair_ip_porta(partes[5]) if len(partes) > 5 else ("*", "*")

        proc_col = " ".join(partes[6:]) if len(partes) > 6 else ""
        m_proc = re.search(r'\("([^"]+)",pid=(\d+)', proc_col)
        nome_proc = m_proc.group(1) if m_proc else "Kernel/Sistema"
        pid = m_proc.group(2) if m_proc else "0"

        caminho = ""
        if pid != "0" and os.path.exists(f"/proc/{pid}/exe"):
            try:
                caminho = os.path.realpath(f"/proc/{pid}/exe")
            except Exception:
                caminho = ""

        if caminho not in cache_hash:
            cache_hash[caminho] = calcular_sha256(caminho)

        assinatura = "Suspeito (/tmp)" if caminho.startswith(("/tmp", "/dev/shm", "/var/tmp")) else ("Binário SO" if caminho else "N/A")

        conexoes.append(
            {
                "proto": proto,
                "estado": "LISTENING" if estado in ("LISTEN", "UNCONN") else "ESTABLISHED",
                "ip_local": ip_local,
                "porta_local": porta_local,
                "ip_remoto": ip_remoto,
                "porta_remoto": porta_remoto,
                "pid": pid,
                "processo": nome_proc,
                "caminho": caminho,
                "assinatura": assinatura,
                "sha256": cache_hash[caminho],
            }
        )
    return conexoes


def classificar_risco(item):
    motivos = []
    nivel = "BAIXO"
    tag = "LOW"

    try:
        porta_num = int(item["porta_local"])
    except ValueError:
        porta_num = 0

    exposta_todas_interfaces = item["ip_local"] in ("0.0.0.0", "::", "*")

    if porta_num in PORTAS_ALTO_RISCO and item["estado"] in ("LISTENING", "LISTEN/UDP"):
        serv = PORTAS_ALTO_RISCO[porta_num]
        if exposta_todas_interfaces:
            nivel = "CRÍTICO"
            tag = "CRIT"
            motivos.append(f"Porta crítica {porta_num} ({serv}) exposta em todas as interfaces ({item['ip_local']})")
        else:
            nivel = "MÉDIO"
            tag = "MED"
            motivos.append(f"Serviço sensível {porta_num} ({serv}) em escuta local")

    if item["assinatura"] not in ("Valid", "Binário SO", "N/A"):
        if nivel != "CRÍTICO":
            nivel = "ALTO"
            tag = "HIGH"
        motivos.append(f"Executável sem assinatura válida ({item['assinatura']})")

    if ip_externo_publico(item["ip_remoto"]):
        if nivel == "BAIXO":
            nivel = "MÉDIO"
            tag = "MED"
        motivos.append(f"Conexão externa ativa com IP público {item['ip_remoto']}")

    if not motivos:
        motivos.append("Comportamento padrão / tráfego interno")

    item["risco"] = nivel
    item["tag"] = tag
    item["diagnostico"] = " | ".join(motivos)
    return item


# ==============================================================================
# CLIENTE DE THREAT INTELLIGENCE (ABUSEIPDB & VIRUSTOTAL)
# ==============================================================================
class ThreatIntelClient:
    def __init__(self):
        self.cfg_path = os.path.join(diretorio_base(), "threat_intel_config.json")
        self.config = self.carregar_config()

    def carregar_config(self):
        if os.path.exists(self.cfg_path):
            try:
                with open(self.cfg_path, "r", encoding="utf-8") as f:
                    return json.load(f)
            except Exception:
                pass
        return {"abuseipdb_key": "", "virustotal_key": ""}

    def salvar_config(self, abuse_key, vt_key):
        self.config = {"abuseipdb_key": abuse_key.strip(), "virustotal_key": vt_key.strip()}
        with open(self.cfg_path, "w", encoding="utf-8") as f:
            json.dump(self.config, f, indent=2)

    def consultar_abuseipdb(self, ip):
        key = self.config.get("abuseipdb_key")
        if not key:
            return "Chave API AbuseIPDB não configurada."
        if not ip_externo_publico(ip):
            return f"O IP {ip} é privado/local (não consultável em Threat Intel)."

        url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={urllib.parse.quote(ip)}&maxAgeInDays=90"
        req = urllib.request.Request(url, headers={"Key": key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                dados = json.loads(resp.read().decode("utf-8")).get("data", {})
                score = dados.get("abuseConfidenceScore", 0)
                pais = dados.get("countryCode", "??")
                isp = dados.get("isp", "Desconhecido")
                reports = dados.get("totalReports", 0)
                return f"AbuseIPDB [{ip}]: Score de Abuso = {score}% | País: {pais} | ISP: {isp} | Denúncias (90d): {reports}"
        except urllib.error.HTTPError as e:
            return f"Erro HTTP AbuseIPDB ({e.code}): verifique sua chave API."
        except Exception as e:
            return f"Falha na consulta AbuseIPDB: {e}"

    def consultar_virustotal(self, sha256):
        key = self.config.get("virustotal_key")
        if not key:
            return "Chave API VirusTotal não configurada."
        if not sha256 or len(sha256) != 64:
            return "Hash SHA-256 indisponível para este processo."

        url = f"https://www.virustotal.com/api/v3/files/{sha256}"
        req = urllib.request.Request(url, headers={"x-apikey": key, "Accept": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=8) as resp:
                attrs = json.loads(resp.read().decode("utf-8")).get("data", {}).get("attributes", {})
                stats = attrs.get("last_analysis_stats", {})
                mal = stats.get("malicious", 0)
                susp = stats.get("suspicious", 0)
                total = sum(stats.values()) if stats else 0
                nome = attrs.get("meaningful_name", "Arquivo")
                return f"VirusTotal [{nome}]: {mal} maliciosos / {susp} suspeitos (de {total} motores AV)"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return "VirusTotal: Hash não encontrado na base pública (arquivo desconhecido/inédito)."
            return f"Erro HTTP VirusTotal ({e.code}): verifique sua chave API."
        except Exception as e:
            return f"Falha na consulta VirusTotal: {e}"


# ==============================================================================
# AÇÕES DE CONTENÇÃO (FIREWALL & ENCERRAMENTO DE PROCESSO)
# ==============================================================================
def bloquear_ip_firewall(ip):
    if not ip_externo_publico(ip):
        return False, "Por segurança, apenas IPs externos públicos podem ser bloqueados."
    nome_regra = f"PortGuard_Block_{ip}"
    if SISTEMA == "Windows":
        cmd = f"New-NetFirewallRule -DisplayName '{nome_regra}' -Direction Outbound -RemoteAddress '{ip}' -Action Block -ErrorAction Stop; New-NetFirewallRule -DisplayName '{nome_regra}_IN' -Direction Inbound -RemoteAddress '{ip}' -Action Block -ErrorAction Stop"
        rc, _, err = run_ps(cmd)
        return rc == 0, err or f"IP {ip} bloqueado (Entrada e Saída) no Windows Firewall."
    else:
        res = executar_comando(["iptables", "-A", "OUTPUT", "-d", ip, "-j", "DROP"])
        return res.returncode == 0, res.stderr or f"IP {ip} bloqueado via iptables."


def bloquear_executavel_firewall(caminho):
    if not caminho or not os.path.isfile(caminho):
        return False, "Caminho do executável inválido ou protegido pelo kernel."
    nome_regra = f"PortGuard_BlockApp_{os.path.basename(caminho)}"
    if SISTEMA == "Windows":
        cmd = f"New-NetFirewallRule -DisplayName '{nome_regra}' -Direction Outbound -Program '{caminho}' -Action Block -ErrorAction Stop"
        rc, _, err = run_ps(cmd)
        return rc == 0, err or f"Executável bloqueado no Windows Firewall:\n{caminho}"
    return False, "Bloqueio por caminho de binário no Linux requer AppArmor/SELinux."


def encerrar_processo(pid):
    if not pid or pid in ("0", "4"):
        return False, "Não é permitido encerrar processos críticos do Kernel/Sistema (PID 0/4)."
    if SISTEMA == "Windows":
        rc, _, err = run_ps(f"Stop-Process -Id {pid} -Force -ErrorAction Stop")
        return rc == 0, err or f"Processo PID {pid} encerrado."
    else:
        res = executar_comando(["kill", "-9", str(pid)])
        return res.returncode == 0, res.stderr or f"Processo PID {pid} encerrado."


# ==============================================================================
# INTERFACE GRÁFICA (TKINTER)
# ==============================================================================
class PortGuardApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Local Exposure & Port Guard — Attack Surface & Threat Intel")
        self.root.geometry("1220x690")
        self.root.minsize(1060, 600)

        ico_path = caminho_recurso("radar.ico")
        if SISTEMA == "Windows" and os.path.exists(ico_path):
            self.root.iconbitmap(ico_path)

        self.ti_client = ThreatIntelClient()
        self.conexoes = []

        # Cabeçalho
        header = tk.Frame(root, bg="#0F172A", pady=14, padx=18)
        header.pack(fill=tk.X)

        tk.Label(
            header,
            text="Local Exposure & Port Guard",
            font=("Segoe UI", 16, "bold"),
            fg="#F8FAFC",
            bg="#0F172A",
        ).pack(side=tk.LEFT)

        self.lbl_resumo = tk.Label(
            header,
            text="Exposição: Analisando...",
            font=("Segoe UI", 12, "bold"),
            fg="#10B981",
            bg="#0F172A",
        )
        self.lbl_resumo.pack(side=tk.RIGHT)

        # Barra de Filtros
        filter_bar = tk.Frame(root, bg="#F1F5F9", pady=8, padx=16)
        filter_bar.pack(fill=tk.X)

        tk.Label(filter_bar, text="Filtro de Exposição:", font=("Segoe UI", 9, "bold"), bg="#F1F5F9").pack(side=tk.LEFT, padx=(0, 4))
        self.combo_filtro = ttk.Combobox(
            filter_bar,
            values=[
                "Todos os Sockets",
                "Apenas Portas Abertas (LISTENING)",
                "Apenas Conexões Externas Públicas",
                "Risco Crítico / Alto / Não Assinados",
            ],
            state="readonly",
            width=34,
        )
        self.combo_filtro.set("Todos os Sockets")
        self.combo_filtro.pack(side=tk.LEFT, padx=(0, 12))
        self.combo_filtro.bind("<<ComboboxSelected>>", lambda e: self.aplicar_filtro_tabela())

        tk.Label(filter_bar, text="Buscar (Porta/Processo/IP):", font=("Segoe UI", 9, "bold"), bg="#F1F5F9").pack(side=tk.LEFT, padx=(0, 4))
        self.var_busca = tk.StringVar()
        self.var_busca.trace_add("write", lambda *args: self.aplicar_filtro_tabela())
        tk.Entry(filter_bar, textvariable=self.var_busca, width=24).pack(side=tk.LEFT)

        tk.Button(filter_bar, text="🔑 Configurar APIs (AbuseIPDB / VT)", font=("Segoe UI", 9), command=self.configurar_apis).pack(side=tk.RIGHT)

        # Barra de Ações
        toolbar = tk.Frame(root, pady=8, padx=16)
        toolbar.pack(fill=tk.X)

        tk.Button(toolbar, text="🔄 Escanear Agora", font=("Segoe UI", 9, "bold"), width=16, command=self.iniciar_scan).pack(side=tk.LEFT, padx=(0, 4))
        tk.Button(toolbar, text="🔍 Inspecionar & Threat Intel", font=("Segoe UI", 9, "bold"), width=24, command=self.inspecionar_selecionado).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="🧱 Bloquear IP no Firewall", font=("Segoe UI", 9, "bold"), width=21, command=self.acao_bloquear_ip).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="🚫 Bloquear App no Firewall", font=("Segoe UI", 9), width=22, command=self.acao_bloquear_app).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="💀 Encerrar PID", font=("Segoe UI", 9), width=14, command=self.acao_matar_pid).pack(side=tk.LEFT, padx=4)
        tk.Button(toolbar, text="📄 Exportar", font=("Segoe UI", 9, "bold"), width=12, command=self.exportar_relatorio).pack(side=tk.RIGHT)

        # Tabela
        frame_tree = tk.Frame(root, padx=16, pady=4)
        frame_tree.pack(fill=tk.BOTH, expand=True)

        colunas = ("risco", "proto", "estado", "local", "remoto", "pid", "processo", "assinatura", "diagnostico")
        self.tree = ttk.Treeview(frame_tree, columns=colunas, show="headings", height=18)

        self.tree.heading("risco", text="Risco")
        self.tree.heading("proto", text="Proto")
        self.tree.heading("estado", text="Estado")
        self.tree.heading("local", text="Endereço Local")
        self.tree.heading("remoto", text="Endereço Remoto")
        self.tree.heading("pid", text="PID")
        self.tree.heading("processo", text="Processo")
        self.tree.heading("assinatura", text="Assinatura")
        self.tree.heading("diagnostico", text="Análise de Exposição (Clique 2x para Threat Intel & SHA-256)")

        self.tree.column("risco", width=75, anchor=tk.CENTER)
        self.tree.column("proto", width=50, anchor=tk.CENTER)
        self.tree.column("estado", width=95, anchor=tk.CENTER)
        self.tree.column("local", width=135)
        self.tree.column("remoto", width=145)
        self.tree.column("pid", width=55, anchor=tk.CENTER)
        self.tree.column("processo", width=135)
        self.tree.column("assinatura", width=95, anchor=tk.CENTER)
        self.tree.column("diagnostico", width=340)

        self.tree.tag_configure("CRIT", background="#FEE2E2", foreground="#991B1B")
        self.tree.tag_configure("HIGH", background="#FFEDD5", foreground="#9A3412")
        self.tree.tag_configure("MED", background="#FEF3C7", foreground="#92400E")
        self.tree.tag_configure("LOW", background="#F8FAFC", foreground="#1E293B")

        self.tree.bind("<Double-1>", lambda e: self.inspecionar_selecionado())

        scroll_y = ttk.Scrollbar(frame_tree, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll_y.set)
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)

        # Rodapé
        footer = tk.Frame(root, pady=8, padx=16)
        footer.pack(fill=tk.X)
        self.lbl_status = tk.Label(footer, text="Mapeando sockets e assinaturas de processos...", font=("Segoe UI", 9))
        self.lbl_status.pack(side=tk.LEFT)
        tk.Label(footer, text="© 2026 Jonhny Santos | Local Exposure & Port Guard", font=("Segoe UI", 9)).pack(side=tk.RIGHT)

        self.iniciar_scan()

    def iniciar_scan(self):
        self.lbl_status.config(text="Coletando conexões ativas, portas em escuta e hashes SHA-256...")
        for item in self.tree.get_children():
            self.tree.delete(item)
        threading.Thread(target=self._worker_scan, daemon=True).start()

    def _worker_scan(self):
        brutos = coletar_conexoes_windows() if SISTEMA == "Windows" else coletar_conexoes_linux()
        processados = [classificar_risco(c) for c in brutos]
        ordem = {"CRÍTICO": 0, "ALTO": 1, "MÉDIO": 2, "BAIXO": 3}
        processados.sort(key=lambda x: (ordem.get(x["risco"], 9), int(x["porta_local"]) if x["porta_local"].isdigit() else 99999))
        self.root.after(0, lambda: self._finalizar_scan(processados))

    def _finalizar_scan(self, processados):
        self.conexoes = processados
        self.aplicar_filtro_tabela()

        crit = sum(1 for c in processados if c["risco"] == "CRÍTICO")
        alt = sum(1 for c in processados if c["risco"] == "ALTO")
        ext = sum(1 for c in processados if ip_externo_publico(c["ip_remoto"]))

        cor = "#EF4444" if crit > 0 else ("#F59E0B" if alt > 0 else "#10B981")
        self.lbl_resumo.config(text=f"Críticos: {crit} | Altos: {alt} | Externos: {ext}", fg=cor)
        self.lbl_status.config(
            text=f"SO: {SISTEMA} | {len(processados)} sockets mapeados | Última varredura: {datetime.datetime.now().strftime('%H:%M:%S')}"
        )

    def aplicar_filtro_tabela(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        filtro = self.combo_filtro.get()
        termo = self.var_busca.get().strip().lower()

        for idx, c in enumerate(self.conexoes):
            if filtro == "Apenas Portas Abertas (LISTENING)" and c["estado"] not in ("LISTENING", "LISTEN/UDP"):
                continue
            if filtro == "Apenas Conexões Externas Públicas" and not ip_externo_publico(c["ip_remoto"]):
                continue
            if filtro == "Risco Crítico / Alto / Não Assinados" and c["risco"] not in ("CRÍTICO", "ALTO"):
                continue

            local_str = f"{c['ip_local']}:{c['porta_local']}"
            remoto_str = f"{c['ip_remoto']}:{c['porta_remoto']}"
            texto_busca = f"{local_str} {remoto_str} {c['processo']} {c['pid']} {c['diagnostico']}".lower()
            if termo and termo not in texto_busca:
                continue

            self.tree.insert(
                "",
                tk.END,
                iid=str(idx),
                values=(
                    c["risco"],
                    c["proto"],
                    c["estado"],
                    local_str,
                    remoto_str,
                    c["pid"],
                    c["processo"],
                    c["assinatura"],
                    c["diagnostico"],
                ),
                tags=(c["tag"],),
            )

    def obter_item_selecionado(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Selecione uma Linha", "Clique em um socket/processo na tabela primeiro.")
            return None
        return self.conexoes[int(sel[0])]

    def configurar_apis(self):
        abuse = simpledialog.askstring(
            "API Key AbuseIPDB",
            "Cole sua chave API gratuita do AbuseIPDB (deixe vazio para manter/limpar):",
            initialvalue=self.ti_client.config.get("abuseipdb_key", ""),
            parent=self.root,
        )
        if abuse is None:
            return
        vt = simpledialog.askstring(
            "API Key VirusTotal",
            "Cole sua chave API gratuita do VirusTotal:",
            initialvalue=self.ti_client.config.get("virustotal_key", ""),
            parent=self.root,
        )
        if vt is None:
            return
        self.ti_client.salvar_config(abuse, vt)
        messagebox.showinfo("Salvo", "Chaves de Threat Intelligence salvas localmente em threat_intel_config.json.")

    def inspecionar_selecionado(self):
        item = self.obter_item_selecionado()
        if not item:
            return

        janela = tk.Toplevel(self.root)
        janela.title(f"Inspeção Forense & Threat Intel — {item['processo']} (PID {item['pid']})")
        janela.geometry("680x470")
        janela.transient(self.root)
        janela.grab_set()

        topo = tk.Frame(janela, bg="#0F172A", pady=12, padx=16)
        topo.pack(fill=tk.X)
        tk.Label(topo, text=f"{item['processo']} (PID {item['pid']}) — Risco: {item['risco']}", font=("Segoe UI", 12, "bold"), fg="#F8FAFC", bg="#0F172A").pack(anchor=tk.W)
        tk.Label(topo, text=f"Local: {item['ip_local']}:{item['porta_local']}  -->  Remoto: {item['ip_remoto']}:{item['porta_remoto']}", font=("Segoe UI", 9), fg="#38BDF8", bg="#0F172A").pack(anchor=tk.W, pady=(4, 0))

        corpo = tk.Frame(janela, padx=16, pady=12)
        corpo.pack(fill=tk.BOTH, expand=True)

        detalhes = (
            f"Caminho do Binário : {item['caminho'] or 'Protegido pelo Kernel / Não disponível'}\n"
            f"Assinatura Digital : {item['assinatura']}\n"
            f"Hash SHA-256       : {item['sha256']}\n"
            f"Diagnóstico Local  : {item['diagnostico']}\n"
            f"{'-' * 72}\n"
            f"Consultando Threat Intelligence (AbuseIPDB & VirusTotal)...\n"
        )

        txt = tk.Text(corpo, wrap=tk.WORD, font=("Consolas", 9), height=14, bg="#F8FAFC", relief=tk.SOLID, borderwidth=1)
        txt.insert("1.0", detalhes)
        txt.pack(fill=tk.BOTH, expand=True)

        def consultar_ti_bg():
            res_ip = self.ti_client.consultar_abuseipdb(item["ip_remoto"])
            res_vt = self.ti_client.consultar_virustotal(item["sha256"])
            saida = f"\n[IP Remoto] {res_ip}\n[Binário]   {res_vt}\n"
            janela.after(0, lambda: txt.insert(tk.END, saida))

        threading.Thread(target=consultar_ti_bg, daemon=True).start()

        botoes = tk.Frame(janela, padx=16, pady=10)
        botoes.pack(fill=tk.X)

        def copiar_sha():
            self.root.clipboard_clear()
            self.root.clipboard_append(item["sha256"])
            messagebox.showinfo("Copiado", "Hash SHA-256 copiado!", parent=janela)

        tk.Button(botoes, text="📋 Copiar SHA-256", font=("Segoe UI", 9, "bold"), command=copiar_sha).pack(side=tk.LEFT)
        tk.Button(botoes, text="Fechar", font=("Segoe UI", 9), width=10, command=janela.destroy).pack(side=tk.RIGHT)

    def acao_bloquear_ip(self):
        item = self.obter_item_selecionado()
        if not item:
            return
        ip = item["ip_remoto"]
        if not ip_externo_publico(ip):
            messagebox.showwarning("IP Inválido", f"O endereço remoto ({ip}) não é um IP público externo.")
            return
        if messagebox.askyesno("Bloquear IP no Firewall", f"Criar regra de bloqueio (Entrada/Saída) para o IP {ip}?"):
            ok, msg = bloquear_ip_firewall(ip)
            messagebox.showinfo("Firewall", msg) if ok else messagebox.showerror("Erro", msg)

    def acao_bloquear_app(self):
        item = self.obter_item_selecionado()
        if not item:
            return
        if messagebox.askyesno("Bloquear Executável", f"Bloquear conexões de saída para:\n{item['caminho']}?"):
            ok, msg = bloquear_executavel_firewall(item["caminho"])
            messagebox.showinfo("Firewall", msg) if ok else messagebox.showerror("Erro", msg)

    def acao_matar_pid(self):
        item = self.obter_item_selecionado()
        if not item:
            return
        if messagebox.askyesno("Encerrar Processo", f"Forçar encerramento do processo {item['processo']} (PID {item['pid']})?"):
            ok, msg = encerrar_processo(item["pid"])
            if ok:
                messagebox.showinfo("Encerrado", msg)
                self.iniciar_scan()
            else:
                messagebox.showerror("Erro", msg)

    def exportar_relatorio(self):
        if not self.conexoes:
            return
        caminho = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("Relatório JSON", "*.json"), ("Relatório HTML", "*.html")],
            initialfile=f"port_guard_{SISTEMA.lower()}_{datetime.date.today()}.json",
        )
        if not caminho:
            return

        if caminho.endswith(".html"):
            linhas = "".join(
                f"<tr><td><b>{c['risco']}</b></td><td>{c['proto']}</td><td>{c['estado']}</td>"
                f"<td>{c['ip_local']}:{c['porta_local']}</td><td>{c['ip_remoto']}:{c['porta_remoto']}</td>"
                f"<td>{c['pid']}</td><td>{c['processo']}</td><td>{c['sha256'][:16]}...</td><td>{c['diagnostico']}</td></tr>"
                for c in self.conexoes
            )
            html = f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8"><title>Relatório Port Guard</title>
<style>body{{font-family:Segoe UI,sans-serif;margin:24px}}table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #cbd5e1;padding:7px;text-align:left;font-size:12px}}th{{background:#0F172A;color:#fff}}</style></head>
<body><h2>Relatório de Exposição de Rede — Local Exposure & Port Guard ({SISTEMA})</h2>
<p>Data: {datetime.datetime.now().strftime('%d/%m/%Y %H:%M:%S')} | {self.lbl_resumo.cget('text')}</p>
<table><tr><th>Risco</th><th>Proto</th><th>Estado</th><th>Local</th><th>Remoto</th><th>PID</th><th>Processo</th><th>SHA-256</th><th>Diagnóstico</th></tr>
{linhas}</table></body></html>"""
            with open(caminho, "w", encoding="utf-8") as f:
                f.write(html)
        else:
            with open(caminho, "w", encoding="utf-8") as f:
                json.dump(
                    {"timestamp": datetime.datetime.now().isoformat(), "sistema": SISTEMA, "sockets": self.conexoes},
                    f,
                    indent=2,
                    ensure_ascii=False,
                )
        messagebox.showinfo("Exportado", f"Relatório salvo em:\n{caminho}")


# ==============================================================================
# MODO CLI / HEADLESS
# ==============================================================================
def main():
    parser = argparse.ArgumentParser(description="Local Exposure & Port Guard")
    parser.add_argument("--scan", action="store_true", help="Executa varredura de portas e processos em modo CLI")
    parser.add_argument("--json", help="Salva o resultado da varredura em JSON")
    args = parser.parse_args()

    if args.scan:
        brutos = coletar_conexoes_windows() if SISTEMA == "Windows" else coletar_conexoes_linux()
        resultados = [classificar_risco(c) for c in brutos]
        print(f"[Port Guard CLI] SO: {SISTEMA} | Total Sockets: {len(resultados)}")
        for r in resultados:
            if r["risco"] in ("CRÍTICO", "ALTO", "MÉDIO"):
                print(f" - [{r['risco']}] {r['proto']} {r['ip_local']}:{r['porta_local']} -> {r['ip_remoto']} | {r['processo']} (PID {r['pid']})")
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(resultados, f, indent=2, ensure_ascii=False)
            print(f"[JSON] Salvo em: {args.json}")
        sys.exit(0)

    root = tk.Tk()
    app = PortGuardApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()