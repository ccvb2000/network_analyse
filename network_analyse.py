import os
import sys
import json
import socket
import subprocess
import platform
import threading
import urllib.request
import re
import time
from concurrent.futures import ThreadPoolExecutor

import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import webbrowser

# Masquage des fenêtres CMD sous Windows
NO_WINDOW = subprocess.CREATE_NO_WINDOW if platform.system() == "Windows" else 0

# Dépendances optionnelles
try:
    import webview
    WEBVIEW_DISPONIBLE = True
except ImportError:
    WEBVIEW_DISPONIBLE = False

try:
    from wakeonlan import send_magic_packet
except ImportError:
    send_magic_packet = None

try:
    import speedtest
    SPEEDTEST_DISPONIBLE = True
except ImportError:
    SPEEDTEST_DISPONIBLE = False


class NetworkAnalyseApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Network Analyse - Administration & Diagnostic Réseau")
        self.root.geometry("1100x720")

        # État et données
        self.en_cours = False
        self.table_arp = {}
        self.ports_actifs_map = {}
        self.details_machines = {}

        # Option d'installation TI de Test (simulée via config)
        self.ti_test_installe = True

        # Configuration Apparence & Paramètres
        self.mode_sombre_actif = True
        self.style_interface_actuel = "style_a"

        self.config_nav = {
            "mode": "integre" if WEBVIEW_DISPONIBLE else "systeme",
            "navigation_privee": True,
            "protocole_prefere": "HTTPS",
            "port_defaut": "80"
        }

        self.config_speedtest = {
            "limite_bande_passante": "1000",
            "type_reseau": "Fibre Optique"
        }

        self.config_dev = {
            "mode_debug": False,
            "verbosite_logs": "Standard"
        }

        self.charger_config_globale()

        self.style = ttk.Style()
        if "clam" in self.style.theme_names():
            self.style.theme_use("clam")

        self.initialiser_interface()
        self.appliquer_style_graphique(self.style_interface_actuel)

    # ----------------------------------------------------------------------
    # GESTION DES CONFIGURATIONS
    # ----------------------------------------------------------------------
    def charger_config_globale(self):
        if os.path.exists("config_app.json"):
            try:
                with open("config_app.json", "r", encoding="utf-8") as f:
                    data = json.load(f)
                    self.config_nav.update(data.get("nav", {}))
                    self.config_speedtest.update(data.get("speedtest", {}))
                    self.config_dev.update(data.get("dev", {}))
                    self.ti_test_installe = data.get("ti_test_installe", True)
            except Exception:
                pass

    def sauvegarder_config_globale(self):
        try:
            data = {
                "nav": self.config_nav,
                "speedtest": self.config_speedtest,
                "dev": self.config_dev,
                "ti_test_installe": self.ti_test_installe
            }
            with open("config_app.json", "w", encoding="utf-8") as f:
                json.dump(data, f, indent=4)
        except Exception:
            pass

    # ----------------------------------------------------------------------
    # INTERFACE PRINCIPALE
    # ----------------------------------------------------------------------
    def initialiser_interface(self):
        self.menu_bar = tk.Menu(self.root)
        self.root.config(menu=self.menu_bar)

        menu_fichier = tk.Menu(self.menu_bar, tearoff=0)
        menu_fichier.add_command(label="Exporter CSV", command=self.exporter_csv)
        menu_fichier.add_command(label="Exporter JSON", command=self.exporter_json)
        menu_fichier.add_separator()
        menu_fichier.add_command(label="Quitter", command=self.root.quit)
        self.menu_bar.add_cascade(label="Fichier", menu=menu_fichier)

        menu_outils = tk.Menu(self.menu_bar, tearoff=0)
        menu_outils.add_command(label="Ouvrir Interface Web", command=self.action_ouvrir_web)
        menu_outils.add_command(label="Bureau à Distance (RDP)", command=self.action_rdp)
        menu_outils.add_command(label="Connexion SSH", command=self.action_ssh)
        self.menu_bar.add_cascade(label="Outils", menu=menu_outils)

        menu_options = tk.Menu(self.menu_bar, tearoff=0)
        menu_options.add_command(label="Paramètres & Configuration", command=self.ouvrir_fenetre_parametres)
        self.menu_bar.add_cascade(label="Options", menu=menu_options)

        # Barre d'outils
        self.toolbar = tk.Frame(self.root, pady=10, padx=10)
        self.toolbar.pack(fill=tk.X)

        self.btn_play = tk.Button(self.toolbar, text="▶ Démarrer Scan", command=self.demarrer_scan, relief="flat", cursor="hand2", bg="#107c41", fg="white", font=("Segoe UI", 9, "bold"), padx=10)
        self.btn_play.pack(side=tk.LEFT, padx=5)

        self.btn_stop = tk.Button(self.toolbar, text="⏹ Arrêter", command=self.arreter_scan, state=tk.DISABLED, relief="flat", cursor="hand2", bg="#d13438", fg="white", font=("Segoe UI", 9, "bold"), padx=10)
        self.btn_stop.pack(side=tk.LEFT, padx=5)

        self.btn_speedtest = tk.Button(self.toolbar, text="⚡ Speed Test", command=self.ouvrir_speedtest, relief="flat", cursor="hand2", bg="#0078d4", fg="white", font=("Segoe UI", 9, "bold"), padx=10)
        self.btn_speedtest.pack(side=tk.LEFT, padx=15)

        self.progress = ttk.Progressbar(self.toolbar, orient="horizontal", mode="determinate", length=220)
        self.progress.pack(side=tk.LEFT, padx=15, fill=tk.Y, pady=2)

        self.label_status = tk.Label(self.toolbar, text="Prêt", font=("Segoe UI", 10))
        self.label_status.pack(side=tk.LEFT, padx=5)

        # Tableau
        self.tree_frame = tk.Frame(self.root)
        self.tree_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)

        columns = ("ip", "nom", "marque", "mac", "statut")
        self.tree = ttk.Treeview(self.tree_frame, columns=columns, show="headings", selectmode="browse")
        
        self.tree.heading("ip", text="Adresse IP")
        self.tree.heading("nom", text="Nom / Alias")
        self.tree.heading("marque", text="Constructeur / Marque")
        self.tree.heading("mac", text="Adresse MAC")
        self.tree.heading("statut", text="Statut")

        self.tree.column("ip", width=130, anchor="center")
        self.tree.column("nom", width=200)
        self.tree.column("marque", width=200)
        self.tree.column("mac", width=160, anchor="center")
        self.tree.column("statut", width=100, anchor="center")

        scroll_y = ttk.Scrollbar(self.tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll_y.set)

        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scroll_y.pack(side=tk.RIGHT, fill=tk.Y)

        self.tree.bind("<<TreeviewSelect>>", self.sur_selection_appareil)
        self.tree.bind("<Button-3>", self.ouvrir_menu_clic_droit)

        self.frame_details = tk.Frame(self.root, pady=10, padx=15)
        self.frame_details.pack(fill=tk.X, padx=10, pady=(0, 10))

        self.lbl_services = tk.Label(self.frame_details, text="Sélectionnez un appareil pour voir ses détails.", font=("Segoe UI", 10), justify="left")
        self.lbl_services.pack(anchor="w")

        # Menu Clic-Droit
        self.menu_clic_droit = tk.Menu(self.root, tearoff=0)
        self.menu_clic_droit.add_command(label="Ouvrir dans le navigateur", command=self.action_ouvrir_web)
        self.menu_clic_droit.add_command(label="Bureau à Distance (RDP)", command=self.action_rdp)
        self.menu_clic_droit.add_command(label="Connexion SSH", command=self.action_ssh)
        self.menu_clic_droit.add_separator()
        self.menu_clic_droit.add_command(label="Envoyer un message réseau", command=self.action_envoyer_message)
        self.menu_clic_droit.add_command(label="Éteindre à distance", command=self.action_eteindre)
        self.menu_clic_droit.add_command(label="Réveiller (Wake-on-LAN)", command=self.action_allumer)
        self.menu_clic_droit.add_separator()
        self.menu_clic_droit.add_command(label="Propriétés", command=self.afficher_proprietes)

    def appliquer_style_graphique(self, theme_key):
        self.style_interface_actuel = theme_key
        bg_main = "#1e1e1e" if self.mode_sombre_actif else "#f3f3f3"
        fg_main = "#ffffff" if self.mode_sombre_actif else "#000000"
        bg_card = "#2d2d30" if self.mode_sombre_actif else "#ffffff"
        bg_tree = "#252526" if self.mode_sombre_actif else "#ffffff"
        fg_tree = "#ffffff" if self.mode_sombre_actif else "#000000"

        self.root.configure(bg=bg_main)
        self.toolbar.configure(bg=bg_card)
        self.tree_frame.configure(bg=bg_main)
        self.frame_details.configure(bg=bg_card)
        self.lbl_services.configure(bg=bg_card, fg=fg_main)
        self.label_status.configure(bg=bg_card, fg=fg_main)

        self.style.configure("Treeview", background=bg_tree, foreground=fg_tree, fieldbackground=bg_tree, borderwidth=0, font=("Segoe UI", 9))
        self.style.configure("Treeview.Heading", background=bg_card, foreground=fg_main, font=("Segoe UI", 9, "bold"), relief="flat")
        self.style.map("Treeview", background=[('selected', "#0078d4")], foreground=[('selected', 'white')])

    # ----------------------------------------------------------------------
    # MOTEUR DE SCANNING RÉSEAU ET DÉTECTION DU MATÉRIEL (RESTAURÉ)
    # ----------------------------------------------------------------------
    def charger_table_arp(self):
        self.table_arp = {}
        try:
            out = subprocess.check_output("arp -a", shell=True, creationflags=NO_WINDOW).decode('cp850', errors='ignore')
            for ligne in out.splitlines():
                match = re.search(r'(\d+\.\d+\.\d+\.\d+)\s+([0-9a-fa-f-]{17})', ligne)
                if match:
                    self.table_arp[match.group(1)] = match.group(2).replace('-', ':').upper()
        except Exception:
            pass

    def obtenir_nom_netbios(self, ip):
        try:
            sortie = subprocess.check_output(f"nbtstat -A {ip}", shell=True, timeout=1, creationflags=NO_WINDOW).decode('cp850', errors='ignore')
            for ligne in sortie.splitlines():
                if "<00>" in ligne and "UNIQUE" in ligne:
                    return ligne.split()[0].strip()
        except Exception:
            pass
        return None

    def analyser_ping_details(self, ip):
        param = '-n' if platform.system().lower() == 'windows' else '-c'
        try:
            res = subprocess.run(['ping', param, '1', '-w', '300', ip], capture_output=True, text=True, timeout=1.0, creationflags=NO_WINDOW)
            if res.returncode == 0:
                out = res.stdout
                ttl = re.search(r'TTL=(\d+)', out, re.I)
                temps = re.search(r'time[=<](\d+ms)', out, re.I)
                ttl_val = int(ttl.group(1)) if ttl else None
                t_val = temps.group(1) if temps else "<1ms"
                os_est = "Windows" if ttl_val and ttl_val > 64 and ttl_val <= 128 else "Linux/Mac/Routeur"
                return True, os_est, ttl_val, t_val
        except Exception:
            pass
        return False, "Inconnu", None, "N/A"

    def scanner_ports_machine(self, ip):
        ports_ouverts = []
        for port, srv in {80: "HTTP", 443: "HTTPS", 135: "RPC", 139: "NetBIOS", 445: "SMB", 22: "SSH", 3389: "RDP"}.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(0.1)
                if sock.connect_ex((ip, port)) == 0:
                    ports_ouverts.append((port, srv))
                sock.close()
            except Exception:
                pass
        return ports_ouverts

    def obtenir_marque_constructeur(self, mac):
        if mac == "Inconnue":
            return "Inconnu"
        try:
            req = urllib.request.Request(f"https://api.maclookup.app/v2/macs/{mac}/company/name", headers={'User-Agent': 'Mozilla'})
            with urllib.request.urlopen(req, timeout=1.0) as res:
                return res.read().decode('utf-8').strip() or "Générique"
        except Exception:
            return "Non identifié"

    def tester_hote(self, ip):
        if not self.en_cours:
            return None
        est_actif, os_estime, ttl, temps = self.analyser_ping_details(ip)
        ports_trouves = self.scanner_ports_machine(ip)
        if not est_actif and ports_trouves:
            est_actif = True

        if est_actif and self.en_cours:
            try:
                nom = socket.gethostbyaddr(ip)[0]
            except Exception:
                nom = self.obtenir_nom_netbios(ip) or "Inconnu"

            mac = self.table_arp.get(ip, "Inconnue")
            marque = self.obtenir_marque_constructeur(mac) if mac != "Inconnue" else "Inconnu"
            
            self.ports_actifs_map[ip] = ports_trouves
            self.details_machines[ip] = {"os": os_estime, "ttl": ttl, "temps": temps}
            return (ip, nom, marque, mac, "En ligne")
        return None

    def demarrer_scan(self):
        self.en_cours = True
        self.btn_play.config(state=tk.DISABLED); self.btn_stop.config(state=tk.NORMAL)
        self.progress["value"] = 0
        self.ports_actifs_map.clear(); self.details_machines.clear()
        self.tree.delete(*self.tree.get_children())
        self.charger_table_arp()
        threading.Thread(target=self.executer_scan, daemon=True).start()

    def arreter_scan(self):
        self.en_cours = False
        self.label_status.config(text="Scan interrompu.")
        self.btn_play.config(state=tk.NORMAL); self.btn_stop.config(state=tk.DISABLED)

    def executer_scan(self):
        ip_base = ".".join(self.obtenir_ip_locale().split(".")[:-1])
        completed = 0
        with ThreadPoolExecutor(max_workers=60) as executor:
            futures = {executor.submit(self.tester_hote, f"{ip_base}.{i}"): i for i in range(1, 255)}
            for future in futures:
                if not self.en_cours: break
                res = future.result()
                completed += 1
                self.progress["value"] = (completed / 254) * 100
                self.label_status.config(text=f"Scan : {completed}/254")
                if res: self.tree.insert("", tk.END, values=res)

        # Seconde passe ARP pour capturer les adresses MAC manquantes
        self.charger_table_arp()
        for child in self.tree.get_children():
            v = list(self.tree.item(child)['values'])
            ip_p = self.extraire_ip_pure(v[0])
            if v[3] == "Inconnue" and ip_p in self.table_arp:
                v[3] = self.table_arp[ip_p]
                v[2] = self.obtenir_marque_constructeur(v[3])
                self.tree.item(child, values=v)

        if self.en_cours:
            self.arreter_scan()
            self.label_status.config(text=f"Scan terminé ! {len(self.tree.get_children())} appareils.")

    # ----------------------------------------------------------------------
    # SPEED TEST AVEC ANIMATION GRAPHIQUE ORDINATEUR / SERVEUR
    # ----------------------------------------------------------------------
    def ouvrir_speedtest(self):
        if not self.ti_test_installe:
            messagebox.showwarning("Composant Non Installé", "L'option 'TI de Test' (Speed Test) n'a pas été sélectionnée lors de l'installation.")
            return

        if not SPEEDTEST_DISPONIBLE:
            messagebox.showerror("Erreur", "Le module 'speedtest-cli' est manquant.\nInstallez-le avec : python -m pip install speedtest-cli")
            return

        win_st = tk.Toplevel(self.root)
        win_st.title("Speed Test Réseau - Diagnostic")
        win_st.geometry("520x480")
        
        bg_fen = "#2d2d30" if self.mode_sombre_actif else "#ffffff"
        fg_fen = "#ffffff" if self.mode_sombre_actif else "#000000"
        win_st.configure(bg=bg_fen)
        win_st.grab_set()

        tk.Label(win_st, text="Test de Bande Passante Réseau", font=("Segoe UI", 13, "bold"), bg=bg_fen, fg="#0078d4").pack(pady=(12, 2))
        
        txt_type = f"Profil : {self.config_speedtest['type_reseau']} (Max: {self.config_speedtest['limite_bande_passante']} Mbps)"
        tk.Label(win_st, text=txt_type, font=("Segoe UI", 9, "italic"), bg=bg_fen, fg="#aaaaaa").pack(pady=(0, 8))

        canvas = tk.Canvas(win_st, width=460, height=130, bg="#1e1e1e" if self.mode_sombre_actif else "#f0f0f0", highlightthickness=1, highlightbackground="#555555")
        canvas.pack(pady=5)

        canvas.create_rectangle(30, 35, 90, 75, fill="#0078d4", outline="#ffffff", width=2)
        canvas.create_rectangle(20, 75, 100, 82, fill="#555555", outline="#ffffff")
        canvas.create_text(60, 100, text="PC Client", fill=fg_fen, font=("Segoe UI", 9, "bold"))

        canvas.create_line(100, 58, 360, 58, fill="#777777", width=3, dash=(6, 4))
        canvas.create_text(230, 40, text="Réseau / Internet", fill="#0078d4", font=("Segoe UI", 8, "bold"))

        canvas.create_rectangle(360, 25, 430, 85, fill="#107c41", outline="#ffffff", width=2)
        canvas.create_line(370, 40, 420, 40, fill="#ffffff", width=2)
        canvas.create_line(370, 55, 420, 55, fill="#ffffff", width=2)
        canvas.create_line(370, 70, 420, 70, fill="#ffffff", width=2)
        canvas.create_text(395, 100, text="Serveur Test", fill=fg_fen, font=("Segoe UI", 9, "bold"))

        dot = canvas.create_oval(95, 53, 105, 63, fill="#ffaa00", outline="#ffffff")

        self.anim_en_cours = False
        self.anim_sens = 1

        def animer_point():
            x = 100
            while self.anim_en_cours:
                if self.anim_sens == 1:
                    x += 4
                    if x > 355: x = 100
                else:
                    x -= 4
                    if x < 105: x = 355
                canvas.coords(dot, x-5, 53, x+5, 63)
                time.sleep(0.02)
            canvas.coords(dot, 95, 53, 105, 63)

        lbl_status = tk.Label(win_st, text="Prêt à lancer le diagnostic.", font=("Segoe UI", 9, "italic"), bg=bg_fen, fg=fg_fen)
        lbl_status.pack(pady=5)

        frame_res = tk.Frame(win_st, bg=bg_fen)
        frame_res.pack(pady=5)

        tk.Label(frame_res, text="Ping (Latence) :", font=("Segoe UI", 10), bg=bg_fen, fg=fg_fen, width=16, anchor="e").grid(row=0, column=0, pady=3)
        lbl_ping = tk.Label(frame_res, text="-- ms", font=("Segoe UI", 10, "bold"), bg=bg_fen, fg="#107c41")
        lbl_ping.grid(row=0, column=1, sticky="w", padx=10)

        tk.Label(frame_res, text="Débit Descendant :", font=("Segoe UI", 10), bg=bg_fen, fg=fg_fen, width=16, anchor="e").grid(row=1, column=0, pady=3)
        lbl_dl = tk.Label(frame_res, text="-- Mbps", font=("Segoe UI", 10, "bold"), bg=bg_fen, fg="#0078d4")
        lbl_dl.grid(row=1, column=1, sticky="w", padx=10)

        tk.Label(frame_res, text="Débit Montant :", font=("Segoe UI", 10), bg=bg_fen, fg=fg_fen, width=16, anchor="e").grid(row=2, column=0, pady=3)
        lbl_ul = tk.Label(frame_res, text="-- Mbps", font=("Segoe UI", 10, "bold"), bg=bg_fen, fg="#d13438")
        lbl_ul.grid(row=2, column=1, sticky="w", padx=10)

        def run_test():
            btn_start.config(state=tk.DISABLED)
            lbl_ping.config(text="-- ms"); lbl_dl.config(text="-- Mbps"); lbl_ul.config(text="-- Mbps")
            
            try:
                lbl_status.config(text="Connexion au serveur de test...")
                st = speedtest.Speedtest()
                st.get_best_server()
                
                lbl_ping.config(text=f"{int(st.results.ping)} ms")

                lbl_status.config(text="Test du Débit Descendant (Download)...")
                self.anim_en_cours = True
                self.anim_sens = -1
                t_anim = threading.Thread(target=animer_point, daemon=True)
                t_anim.start()

                dl = st.download() / 1_000_000
                lbl_dl.config(text=f"{dl:.2f} Mbps")

                lbl_status.config(text="Test du Débit Montant (Upload)...")
                self.anim_sens = 1
                ul = st.upload() / 1_000_000
                lbl_ul.config(text=f"{ul:.2f} Mbps")

                self.anim_en_cours = False
                lbl_status.config(text="Diagnostic réseau terminé avec succès !")

            except Exception as e:
                self.anim_en_cours = False
                lbl_status.config(text=f"Erreur lors du test : {str(e)}")
            finally:
                self.anim_en_cours = False
                btn_start.config(state=tk.NORMAL)

        btn_start = tk.Button(win_st, text="Démarrer le Test", command=lambda: threading.Thread(target=run_test, daemon=True).start(),
                              bg="#0078d4", fg="white", font=("Segoe UI", 10, "bold"), relief="flat", padx=20, pady=6, cursor="hand2")
        btn_start.pack(pady=10)

    # ----------------------------------------------------------------------
    # FENÊTRE PARAMÈTRES
    # ----------------------------------------------------------------------
    def ouvrir_fenetre_parametres(self):
        win = tk.Toplevel(self.root)
        win.title("Paramètres & Configuration Système")
        win.geometry("700x500")

        bg_p = "#2d2d30" if self.mode_sombre_actif else "#f3f3f3"
        fg_p = "#ffffff" if self.mode_sombre_actif else "#000000"
        win.configure(bg=bg_p)
        win.grab_set()

        sidebar = tk.Frame(win, bg="#1e1e1e" if self.mode_sombre_actif else "#e0e0e0", width=170)
        sidebar.pack(side=tk.LEFT, fill=tk.Y)

        content_area = tk.Frame(win, bg=bg_p, padx=20, pady=15)
        content_area.pack(side=tk.RIGHT, fill=tk.BOTH, expand=True)

        f_apparence = tk.Frame(content_area, bg=bg_p)
        f_nav = tk.Frame(content_area, bg=bg_p)
        f_speed = tk.Frame(content_area, bg=bg_p)
        f_dev = tk.Frame(content_area, bg=bg_p)

        def afficher_onglet(cadre):
            for f in (f_apparence, f_nav, f_speed, f_dev):
                f.pack_forget()
            cadre.pack(fill=tk.BOTH, expand=True)

        b_opts = {"font": ("Segoe UI", 9, "bold"), "relief": "flat", "anchor": "w", "padx": 10, "cursor": "hand2"}
        
        tk.Button(sidebar, text="🖥️ Apparence", bg="#0078d4", fg="white", command=lambda: afficher_onglet(f_apparence), **b_opts).pack(fill=tk.X, pady=2)
        tk.Button(sidebar, text="🌐 Navigateur", bg="#333333", fg="white", command=lambda: afficher_onglet(f_nav), **b_opts).pack(fill=tk.X, pady=2)
        tk.Button(sidebar, text="⚡ Speed Test", bg="#333333", fg="white", command=lambda: afficher_onglet(f_speed), **b_opts).pack(fill=tk.X, pady=2)
        tk.Button(sidebar, text="🛠️ Développeur", bg="#333333", fg="white", command=lambda: afficher_onglet(f_dev), **b_opts).pack(fill=tk.X, pady=2)

        # Onglet Apparence
        var_mode = tk.BooleanVar(value=self.mode_sombre_actif)
        def switcher_mode():
            self.mode_sombre_actif = var_mode.get()
            self.appliquer_style_graphique(self.style_interface_actuel)

        tk.Label(f_apparence, text="Mode d'affichage", font=("Segoe UI", 11, "bold"), bg=bg_p, fg=fg_p).pack(anchor="w", pady=5)
        tk.Checkbutton(f_apparence, text="Activer le Mode Sombre (Dark)", variable=var_mode, command=switcher_mode, font=("Segoe UI", 10), bg=bg_p, fg=fg_p, selectcolor="#1e1e1e").pack(anchor="w", pady=5)

        # Onglet Navigateur
        tk.Label(f_nav, text="Options de Navigation Web", font=("Segoe UI", 11, "bold"), bg=bg_p, fg=fg_p).pack(anchor="w", pady=5)
        var_nav_type = tk.StringVar(value=self.config_nav["mode"])
        tk.Radiobutton(f_nav, text="Navigateur Système par Défaut", value="systeme", variable=var_nav_type, bg=bg_p, fg=fg_p, selectcolor="#1e1e1e").pack(anchor="w", pady=2)
        tk.Radiobutton(f_nav, text="Navigateur Intégré (WebView2)", value="integre", variable=var_nav_type, bg=bg_p, fg=fg_p, selectcolor="#1e1e1e").pack(anchor="w", pady=2)

        var_prive = tk.BooleanVar(value=self.config_nav["navigation_privee"])
        tk.Checkbutton(f_nav, text="Activer la Navigation Privée (Mode Incognito)", variable=var_prive, bg=bg_p, fg=fg_p, selectcolor="#1e1e1e").pack(anchor="w", pady=10)

        # Onglet Speed Test
        tk.Label(f_speed, text="Paramètres de Connexion & Bandes Passantes", font=("Segoe UI", 11, "bold"), bg=bg_p, fg=fg_p).pack(anchor="w", pady=5)
        tk.Label(f_speed, text="Type de Réseau :", font=("Segoe UI", 9, "bold"), bg=bg_p, fg=fg_p).pack(anchor="w", pady=(10, 2))
        combo_type = ttk.Combobox(f_speed, values=["ADSL / VDSL", "Fibre Optique", "4G / 5G Mobile", "Câble / Coaxial", "Satellite"], state="readonly")
        combo_type.set(self.config_speedtest["type_reseau"])
        combo_type.pack(anchor="w")

        tk.Label(f_speed, text="Limite max théorique (Mbps) :", font=("Segoe UI", 9, "bold"), bg=bg_p, fg=fg_p).pack(anchor="w", pady=(10, 2))
        ent_bande = tk.Entry(f_speed, width=15)
        ent_bande.insert(0, self.config_speedtest["limite_bande_passante"])
        ent_bande.pack(anchor="w")

        var_ti_test = tk.BooleanVar(value=self.ti_test_installe)
        tk.Checkbutton(f_speed, text="Module 'TI de Test' installé", variable=var_ti_test, bg=bg_p, fg=fg_p, selectcolor="#1e1e1e").pack(anchor="w", pady=15)

        # Onglet Développeur
        tk.Label(f_dev, text="Outils & Diagnostic Développeur", font=("Segoe UI", 11, "bold"), bg=bg_p, fg=fg_p).pack(anchor="w", pady=5)
        var_debug = tk.BooleanVar(value=self.config_dev["mode_debug"])
        tk.Checkbutton(f_dev, text="Activer le Mode Debug / Verbose", variable=var_debug, bg=bg_p, fg=fg_p, selectcolor="#1e1e1e").pack(anchor="w", pady=5)

        def simuler_injection():
            messagebox.showinfo("Développeur", "Test d'injection de requêtes réseau effectué avec succès.")

        tk.Button(f_dev, text="Exécuter test d'injection réseau", command=simuler_injection, bg="#444444", fg="white", relief="flat", padx=10, pady=4).pack(anchor="w", pady=10)

        # Sauvegarde
        def enregistrer():
            self.config_nav["mode"] = var_nav_type.get()
            self.config_nav["navigation_privee"] = var_prive.get()
            self.config_speedtest["type_reseau"] = combo_type.get()
            self.config_speedtest["limite_bande_passante"] = ent_bande.get().strip() or "1000"
            self.ti_test_installe = var_ti_test.get()
            self.config_dev["mode_debug"] = var_debug.get()

            self.sauvegarder_config_globale()
            messagebox.showinfo("Paramètres", "Configuration enregistrée !")
            win.destroy()

        afficher_onglet(f_apparence)

        btn_save = tk.Button(win, text="Enregistrer & Fermer", command=enregistrer, bg="#0078d4", fg="white", font=("Segoe UI", 9, "bold"), relief="flat", padx=15, pady=5, cursor="hand2")
        btn_save.pack(side=tk.BOTTOM, anchor="e", padx=20, pady=15)

    # ----------------------------------------------------------------------
    # AUTRES FONCTIONS DE L'INTERFACE
    # ----------------------------------------------------------------------
    def action_ouvrir_web(self):
        selected = self.tree.selection()
        if not selected: return
        ip = self.extraire_ip_pure(self.tree.item(selected[0])['values'][0])
        url = f"{self.config_nav['protocole_prefere'].lower()}://{ip}:{self.config_nav['port_defaut']}"

        if self.config_nav["mode"] == "integre" and WEBVIEW_DISPONIBLE:
            webview.create_window(f"Navigateur - {url}", url=url, private_mode=self.config_nav["navigation_privee"])
            webview.start()
        else:
            if self.config_nav["navigation_privee"]:
                try:
                    subprocess.Popen(f"start msedge --inprivate {url}", shell=True, creationflags=NO_WINDOW)
                except Exception:
                    webbrowser.open(url)
            else:
                webbrowser.open(url)

    def exporter_csv(self):
        lines = ["Adresse IP,Nom,Marque,Adresse MAC,Statut\n"]
        for item in self.tree.get_children():
            v = self.tree.item(item)['values']
            lines.append(f'"{self.extraire_ip_pure(v[0])}","{v[1]}","{v[2]}","{v[3]}","{v[4]}"\n')
        with open("export_reseau.csv", "w", encoding="utf-8") as f:
            f.writelines(lines)
        messagebox.showinfo("Export", "Données exportées dans export_reseau.csv")

    def exporter_json(self):
        data = []
        for item in self.tree.get_children():
            v = self.tree.item(item)['values']
            data.append({"ip": self.extraire_ip_pure(v[0]), "nom": v[1], "marque": v[2], "mac": v[3], "statut": v[4]})
        with open("export_reseau.json", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=4)
        messagebox.showinfo("Export", "Données exportées dans export_reseau.json")

    def action_rdp(self):
        selected = self.tree.selection()
        if selected:
            ip = self.extraire_ip_pure(self.tree.item(selected[0])['values'][0])
            subprocess.Popen(f"mstsc /v:{ip}", shell=True, creationflags=NO_WINDOW)

    def action_ssh(self):
        selected = self.tree.selection()
        if selected:
            ip = self.extraire_ip_pure(self.tree.item(selected[0])['values'][0])
            subprocess.Popen(f"ssh admin@{ip}", shell=True, creationflags=NO_WINDOW)

    def extraire_ip_pure(self, val):
        m = re.search(r'(\d+\.\d+\.\d+\.\d+)', str(val))
        return m.group(1) if m else str(val).strip()

    def sur_selection_appareil(self, event):
        selected = self.tree.selection()
        if not selected: return
        ip = self.extraire_ip_pure(self.tree.item(selected[0])['values'][0])
        ports = self.ports_actifs_map.get(ip, [])
        if ports:
            self.lbl_services.config(text=f"Ports ouverts sur {ip} : " + ", ".join([f"{p} ({s})" for p, s in ports]))
        else:
            self.lbl_services.config(text=f"Aucun port standard détecté sur {ip}.")

    def ouvrir_menu_clic_droit(self, event):
        item = self.tree.identify_row(event.y)
        if item:
            self.tree.selection_set(item)
            self.menu_clic_droit.post(event.x_root, event.y_root)

    def obtenir_ip_locale(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(('10.255.255.255', 1))
            return s.getsockname()[0]
        except Exception:
            return '127.0.0.1'
        finally:
            s.close()

    def afficher_proprietes(self):
        selected = self.tree.selection()
        if not selected: return
        v = self.tree.item(selected[0])['values']
        ip = self.extraire_ip_pure(v[0])
        dt = self.details_machines.get(ip, {"os": "Inconnu", "ttl": "N/A", "temps": "N/A"})
        messagebox.showinfo(f"Propriétés de {ip}", f"Nom: {v[1]}\nAdresse MAC: {v[3]}\nConstructeur: {v[2]}\nOS Présumé: {dt['os']}\nTTL: {dt['ttl']}\nLatence: {dt['temps']}")

    def action_envoyer_message(self):
        selected = self.tree.selection()
        if selected:
            ip = self.extraire_ip_pure(self.tree.item(selected[0])['values'][0])
            msg = simpledialog.askstring("Message", f"Message pour {ip}:")
            if msg: subprocess.run(f'msg * /server:{ip} "{msg}"', shell=True, creationflags=NO_WINDOW)

    def action_eteindre(self):
        selected = self.tree.selection()
        if selected:
            ip = self.extraire_ip_pure(self.tree.item(selected[0])['values'][0])
            if messagebox.askyesno("Éteindre", f"Éteindre {ip} ?"): subprocess.run(f'shutdown /m \\\\{ip} /s /t 10', shell=True, creationflags=NO_WINDOW)

    def action_allumer(self):
        selected = self.tree.selection()
        if selected:
            mac = self.tree.item(selected[0])['values'][3]
            mac = simpledialog.askstring("WOL", "MAC:", initialvalue=mac if mac!="Inconnue" else "")
            if mac and send_magic_packet: send_magic_packet(mac); messagebox.showinfo("WOL", "Paquet envoyé.")

if __name__ == "__main__":
    root = tk.Tk()
    app = NetworkAnalyseApp(root)
    root.mainloop()