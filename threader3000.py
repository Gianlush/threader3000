#!/usr/bin/python3
# Threader3000 - Multi-threader Port Scanner
# A project by The Mayor
# v1.0.7 (modified: CLI arguments, multi-target input from file like nmap -iL)
# https://github.com/dievus/threader3000
# Licensed under GNU GPLv3 Standards.  https://www.gnu.org/licenses/gpl-3.0.en.html

import argparse
import errno
import os
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections import Counter
from queue import Queue
from datetime import datetime

DEFAULT_THREADS = 200
SOCKET_TIMEOUT = 0.30
LIVE_HOSTS_FILE = "live_hosts.txt"

# Retry: Linux ritrasmette il SYN dopo ~1s, quindi con il timeout del primo
# passaggio (0.3s) un solo SYN perso basta a "perdere" una porta aperta.
# Il retry usa un timeout piu' lungo cosi' una ritrasmissione puo' arrivare.
RETRY_TIMEOUT_FACTOR = 3
RETRY_MIN_TIMEOUT = 1.5

# Errori che indicano risorse locali esaurite (non un problema del target)
RESOURCE_ERRNOS = {errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM,
                   errno.EADDRNOTAVAIL}
UNREACH_ERRNOS = {errno.ENETUNREACH, errno.EHOSTUNREACH, errno.ENETDOWN}

# Posizioni tipiche di nmap-services (oltre a $NMAPDIR)
NMAP_SERVICES_PATHS = [
    "/usr/share/nmap/nmap-services",
    "/usr/local/share/nmap/nmap-services",
    "/opt/homebrew/share/nmap/nmap-services",
    "/opt/local/share/nmap/nmap-services",
    os.path.expanduser("~/.nmap/nmap-services"),
    r"C:\Program Files (x86)\Nmap\nmap-services",
    r"C:\Program Files\Nmap\nmap-services",
]

DESCRIPTION = """\
Threader3000 - scanner TCP multi-thread (connect scan, di default porte 1-65535).
Al termine propone (e opzionalmente lancia) una scansione nmap mirata
sulle sole porte trovate aperte.
"""

EPILOG = """\
GUIDA RAPIDA
  Nmap
    Il comando suggerito e' sempre: nmap -p<porte> -sV -sC -T5 -Pn --open ...
    Al termine viene chiesta conferma prima di lanciarlo; con -f (--force)
    parte subito senza chiedere, utile per script e esecuzioni non presidiate.
    Se non e' stata trovata nessuna porta aperta, nmap non viene lanciato
    neanche con -f.

  Proxychains
    Se lo script viene lanciato con proxychains (proxychains -q {prog} ...)
    viene rilevato in automatico (LD_PRELOAD): il comando nmap suggerito
    diventa "proxychains -q nmap -p<porte> -sT -sV ..." (-sT = connect scan,
    l'unico che passa dal proxy) e a nmap si passa il target originale
    invece dell'IP risolto. Nessuna opzione da impostare.
    Con il proxy le risposte sono piu' lente: se mancano porte aperte
    riduci -t.

ESEMPI
  {prog} -i 10.10.10.5
  {prog} -i targets.txt
  {prog} -i targets.txt -t 500 -c 1000 -o clienteX_internal
  {prog} -i targets.txt --top-ports 1000 -c 200
  {prog} -i targets.txt --top-ports 1000 -f
  {prog} -i targets.txt -t 300 --timeout 1 -r 2
"""


def non_negative_int(value):
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("deve essere un numero intero")
    if n < 0:
        raise argparse.ArgumentTypeError("deve essere >= 0")
    return n


def positive_float(value):
    try:
        x = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("deve essere un numero")
    if x <= 0:
        raise argparse.ArgumentTypeError("deve essere > 0")
    return x


def positive_int(value):
    try:
        n = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("deve essere un numero intero")
    if n < 1:
        raise argparse.ArgumentTypeError("deve essere >= 1")
    return n


def build_parser():
    prog = os.path.basename(sys.argv[0])
    parser = argparse.ArgumentParser(
        prog=prog,
        description=DESCRIPTION,
        epilog=EPILOG.format(threads=DEFAULT_THREADS, live=LIVE_HOSTS_FILE, prog=prog),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-i", "--input", required=True, metavar="TARGET|FILE",
        help="IP/hostname singolo oppure file con un target per riga (equivalente di nmap -iL)")
    parser.add_argument(
        "-t", "--threads", type=positive_int, default=DEFAULT_THREADS, metavar="N",
        help="numero di thread per la scansione (default: %(default)s)")
    parser.add_argument(
        "--timeout", type=positive_float, default=SOCKET_TIMEOUT, metavar="SEC",
        help="timeout di connessione per porta, in secondi (default: %(default)s). "
             "Alzalo su VPN/proxy o reti lente")
    parser.add_argument(
        "-r", "--retries", type=non_negative_int, default=1, metavar="N",
        help="quante volte ri-testare le porte andate in timeout o in errore, con "
             "timeout piu' lungo, per recuperare porte aperte perse. 0 = disattivato "
             "(default: %(default)s)")
    parser.add_argument(
        "-c", "--max-closed", type=positive_int, default=None, metavar="N",
        help="interrompe la scansione di un host dopo N porte non aperte senza "
             "alcuna porta aperta trovata (default: disattivato)")
    parser.add_argument(
        "--top-ports", type=positive_int, default=None, metavar="N",
        help="scansiona solo le N porte TCP piu' frequenti (come nmap --top-ports), "
             "in ordine di frequenza (default: tutte le porte 1-65535)")
    parser.add_argument(
        "-o", "--output", default=None, metavar="NOME",
        help="nome di cartella/file di output (default: nome file di input o IP)")
    parser.add_argument(
        "-f", "--force", action="store_true",
        help="lancia la scansione nmap suggerita al termine senza chiedere conferma "
             "(default: chiede conferma)")
    return parser


def load_targets(user_input):
    """
    Ritorna (targets, from_file, default_label)
      targets       : lista di tuple (originale, ip risolto), senza duplicati
      from_file     : True se l'input era un file (equivalente di nmap -iL)
      default_label : nome di default per cartella di output e -oA
    """
    user_input = user_input.strip()
    from_file = os.path.isfile(user_input)

    if from_file:
        with open(user_input, "r") as f:
            raw = [l.strip() for l in f]
        raw = [l for l in raw if l and not l.startswith("#")]
        label = os.path.splitext(os.path.basename(user_input))[0]
    else:
        raw = [user_input]
        label = user_input

    targets, seen = [], set()
    for entry in raw:
        try:
            ip = socket.gethostbyname(entry)
        except (UnboundLocalError, socket.gaierror):
            print("[-] Impossibile risolvere '{}', salto [-]".format(entry))
            continue
        if ip in seen:
            continue
        seen.add(ip)
        targets.append((entry, ip))

    return targets, from_file, label


def load_tcp_frequencies():
    """
    Legge nmap-services e ritorna {porta: frequenza} per le sole porte TCP
    (ordine del dict = ordine del file), oppure None se il file non si trova.
    """
    candidates = []
    nmapdir = os.environ.get("NMAPDIR")
    if nmapdir:
        candidates.append(os.path.join(nmapdir, "nmap-services"))
    candidates += NMAP_SERVICES_PATHS

    path = next((c for c in candidates if os.path.isfile(c)), None)
    if not path:
        return None

    freq = {}
    try:
        with open(path, "r", errors="ignore") as f:
            for line in f:
                if not line.strip() or line.startswith("#"):
                    continue
                parts = line.split()
                if len(parts) < 3:
                    continue
                try:
                    port_s, proto = parts[1].split("/")
                    if proto != "tcp":
                        continue
                    port = int(port_s)
                    fr = float(parts[2])
                except ValueError:
                    continue
                if port not in freq or fr > freq[port]:
                    freq[port] = fr
    except OSError:
        return None
    return freq or None


def ports_from_nmap(n):
    """
    Chiede a nmap stesso quali sono le N top ports TCP: scansione lampo di
    127.0.0.1 con -v -oG -, la riga '# Ports scanned: TCP(N;...)' elenca
    l'insieme esatto. Ritorna lista ordinata numericamente, o None.
    """
    cmd = ["nmap", "-v", "-sT", "-Pn", "-n", "--top-ports", str(n),
           "-oG", "-", "127.0.0.1"]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except (OSError, subprocess.SubprocessError):
        return None

    m = re.search(r"Ports scanned:\s*TCP\(\d+;([^)]*)\)", out)
    if not m:
        return None

    ports = []
    try:
        for part in m.group(1).split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a, b = part.split("-", 1)
                ports.extend(range(int(a), int(b) + 1))
            else:
                ports.append(int(part))
    except ValueError:
        return None
    return sorted(set(ports)) or None


def get_top_ports(n):
    """
    Ritorna (porte, descrizione sorgente), con le porte in ordine di
    frequenza decrescente quando nmap-services e' disponibile.
    (None, None) se non si riesce a ottenere la lista.
    """
    if n >= 65535:
        return list(range(1, 65536)), "all ports"

    freq = load_tcp_frequencies()

    # Via principale: nmap-services letto direttamente (istantaneo, nessun processo).
    # L'insieme coincide con quello di nmap --top-ports (verificato con nmap 7.94).
    if freq and len(freq) >= n:
        ports = sorted(freq, key=lambda p: -freq[p])[:n]
        return ports, "nmap-services, ordered by frequency"

    # Ripiego: chiede la lista a nmap stesso
    ports = ports_from_nmap(n)

    if ports is not None:
        if freq:
            # sort stabile: a pari frequenza resta l'ordine numerico
            ports.sort(key=lambda p: -freq.get(p, 0.0))
            return ports, "nmap, ordered by frequency (nmap-services)"
        return ports, "nmap, numeric order (nmap-services not found)"

    if freq:
        ports = sorted(freq, key=lambda p: -freq[p])[:n]
        if len(ports) < n:
            print("[!] nmap-services contiene solo {} porte TCP, ne uso {}".format(
                len(ports), len(ports)))
        return ports, "nmap-services, ordered by frequency (nmap not usable)"

    return None, None


def detect_proxychains():
    """
    True se il processo gira sotto proxychains (proxychains-ng / proxychains).
    proxychains inietta la sua libreria con LD_PRELOAD (Linux) o
    DYLD_INSERT_LIBRARIES (macOS); come controprova si guarda anche
    /proc/self/maps. Non funziona su Windows (proxychains non esiste li').
    """
    for var in ("LD_PRELOAD", "DYLD_INSERT_LIBRARIES"):
        if "proxychains" in os.environ.get(var, "").lower():
            return True
    try:
        with open("/proc/self/maps", "r") as f:
            return any("libproxychains" in line for line in f)
    except OSError:
        return False


def proxychains_binary():
    """
    Nome reale del comando da eseguire: proxychains4 o proxychains, a seconda
    di quale e' nel PATH. Serve solo per l'esecuzione: a schermo si stampa
    sempre "proxychains".
    """
    for name in ("proxychains4", "proxychains"):
        if shutil.which(name):
            return name
    return "proxychains"


def try_connect(ip, port, timeout):
    """
    Un tentativo di connessione. Ritorna (esito, dettaglio):
      open      porta aperta
      refused   RST: porta chiusa, host raggiungibile (esito definitivo)
      timeout   nessuna risposta: filtrata OPPURE SYN perso/in ritardo
      unreach   rete/host irraggiungibile (ICMP)
      resource  risorse locali esaurite (file aperti, porte effimere, buffer)
      other     qualsiasi altro errore
    Non solleva mai eccezioni: un errore non deve poter far morire il thread
    ne' far sparire la porta in silenzio.
    """
    s = None
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect((ip, port))
        return "open", None
    except ConnectionRefusedError:
        return "refused", None
    except (socket.timeout, TimeoutError):
        return "timeout", None
    except OSError as e:
        name = errno.errorcode.get(e.errno, type(e).__name__)
        if e.errno in RESOURCE_ERRNOS:
            time.sleep(0.05)   # lascia respirare il sistema prima del prossimo tentativo
            return "resource", name
        if e.errno in UNREACH_ERRNOS:
            return "unreach", name
        return "other", name
    except Exception as e:
        return "other", type(e).__name__
    finally:
        if s is not None:
            try:
                s.close()
            except OSError:
                pass


class HostState:
    """Stato di scansione di un singolo host (condiviso tra i thread)."""

    def __init__(self):
        self.open_ports = []
        self.refused = 0     # RST: porta chiusa, host raggiungibile
        # porta -> (esito, dettaglio) per i tentativi NON conclusivi:
        # timeout, irraggiungibile, errori locali. Sono le candidate al retry.
        self.inconc = {}
        self.recovered = 0   # porte aperte perse al primo passaggio e recuperate dal retry
        self.aborted = threading.Event()

    @property
    def non_open(self):
        return self.refused + len(self.inconc)


def run_scan(args):
    lock = threading.Lock()
    states = {}

    # Banner
    print("-" * 60)
    print("        Threader 3000 - Multi-threaded Port Scanner          ")
    print("                       Version 1.0.7                    ")
    print("                   A project by The Mayor               ")
    print("-" * 60)

    try:
        targets, from_file, default_label = load_targets(args.input)
    except OSError as e:
        print("\n[-]Cannot read target file: {}[-]\n".format(e))
        sys.exit(1)

    if not targets:
        print("\n[-]Invalid format. Please use a correct IP or web address (or a valid target file)[-]\n")
        sys.exit(1)

    label = args.output if args.output else default_label
    # label = cartella di output (puo' contenere sottocartelle, es. nmap/10.0.0.1);
    # out_name = nome base dei file nmap: finiscono in <label>/<out_name>.{nmap,gnmap,xml}
    out_name = os.path.basename(os.path.normpath(label)) or label

    # Ogni thread tiene aperto un socket: servono almeno ~thread+64 file descriptor.
    # Se il limite (ulimit -n) e' piu' basso lo si alza fin dove il sistema permette,
    # altrimenti si riducono i thread invece di perdere porte in silenzio.
    n_threads = args.threads
    fd_note = None
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        need = n_threads + 64
        if soft != resource.RLIM_INFINITY and soft < need:
            new_soft = need if hard == resource.RLIM_INFINITY else min(need, hard)
            resource.setrlimit(resource.RLIMIT_NOFILE, (new_soft, hard))
            fd_note = "[i] ulimit -n alzato da {} a {}".format(soft, new_soft)
            soft = new_soft
        if soft != resource.RLIM_INFINITY and soft < need:
            n_threads = max(10, soft - 64)
            fd_note = ("[!] ulimit -n = {} troppo basso per {} thread: uso {} thread "
                       "(alza il limite con 'ulimit -n {}' per usarne di piu')").format(
                           soft, args.threads, n_threads, need)
    except (ImportError, ValueError, OSError):
        pass

    # Lista delle porte da scansionare (in ordine di test)
    if args.top_ports:
        t_res = datetime.now()
        scan_ports, ports_source = get_top_ports(args.top_ports)
        res_time = datetime.now() - t_res
        if not scan_ports:
            print("\n[-]Impossibile ottenere la lista delle top ports: nmap non utilizzabile "
                  "e nmap-services non trovato (prova a impostare NMAPDIR)[-]\n")
            sys.exit(1)
    else:
        scan_ports, ports_source = list(range(1, 65536)), "all ports"

    print("-" * 60)
    if from_file:
        print("Scanning {} targets from file {}".format(len(targets), args.input))
    else:
        print("Scanning target " + targets[0][1])
    print("Threads: {}  |  Timeout: {}s  |  Retries: {}  |  Max closed ports: {}  |  Output: {}".format(
        n_threads, args.timeout, args.retries,
        args.max_closed if args.max_closed else "disabled",
        label))
    if fd_note:
        print(fd_note)
    if args.top_ports:
        print("Ports: top {} TCP ({} ports) - source: {} (resolved in {:.2f}s)".format(
            args.top_ports, len(scan_ports), ports_source, res_time.total_seconds()))
    else:
        print("Ports: 1-65535")
    proxied = detect_proxychains()
    if proxied:
        print("[proxychains] rilevato: scansione tramite proxy, il comando nmap "
              "suggerito usera' proxychains + -sT")
        print("[proxychains] i tempi di risposta aumentano: se vedi falsi negativi "
              "riduci -t (es. -t 20)")
    print("Time started: " + str(datetime.now()))
    print("-" * 60)
    t1 = datetime.now()

    def portscan(ip, port, st, timeout, sem, is_retry):
        if st.aborted.is_set():
            return
        if sem is not None:
            sem.acquire()
        try:
            kind, detail = try_connect(ip, port, timeout)
        finally:
            if sem is not None:
                sem.release()

        with lock:
            if kind == "open":
                st.inconc.pop(port, None)
                st.open_ports.append(port)
                tag = " (found on retry)" if is_retry else ""
                if is_retry:
                    st.recovered += 1
                if from_file:
                    print("{}: port {} is open{}".format(ip, port, tag), flush=True)
                else:
                    print("Port {} is open{}".format(port, tag), flush=True)
                return
            if kind == "refused":
                if is_retry:
                    st.inconc.pop(port, None)
                st.refused += 1
            else:
                st.inconc[port] = (kind, detail)
            if is_retry:
                return
            if (args.max_closed and not st.open_ports
                    and st.non_open >= args.max_closed
                    and not st.aborted.is_set()):
                st.aborted.set()
                print("[!] {}: {} closed/filtered ports and no open ones "
                      "(refused={}, timeout/other={}), skipping host".format(
                          ip, st.non_open, st.refused, len(st.inconc)), flush=True)

    def threader():
        while True:
            item = q.get()
            try:
                portscan(*item)
            except Exception as e:  # il worker non deve mai morire
                with lock:
                    item[2].inconc[item[1]] = ("other", type(e).__name__)
            finally:
                q.task_done()

    q = Queue()

    # Pool di thread creato una sola volta e riusato per tutti gli host
    for _ in range(n_threads):
        t = threading.Thread(target=threader)
        t.daemon = True
        t.start()

    def run_pass(ip, st, ports, timeout, sem=None, is_retry=False):
        for port in ports:
            q.put((ip, port, st, timeout, sem, is_retry))
        q.join()

    def retry_host(ip, st):
        """Ri-testa timeout ed errori con timeout piu' lungo (copre la ritrasmissione del SYN)."""
        if args.retries < 1 or st.aborted.is_set():
            return
        retry_timeout = max(args.timeout * RETRY_TIMEOUT_FACTOR, RETRY_MIN_TIMEOUT)
        for attempt in range(1, args.retries + 1):
            todo = sorted(p for p, (k, _) in st.inconc.items()
                          if k in ("timeout", "resource", "other"))
            if not todo:
                return
            # se ci sono stati errori di risorse locali meno concorrenza, altrimenti si ripeterebbero
            had_resource = any(k == "resource" for k, _ in st.inconc.values())
            conc = max(10, n_threads // 4) if had_resource else n_threads
            sem = threading.BoundedSemaphore(conc)
            est = len(todo) * retry_timeout / max(1, conc)
            with lock:
                print("[retry {}/{}] {}: re-testing {} ports (timeout {:.1f}s, up to ~{:.0f}s)".format(
                    attempt, args.retries, ip, len(todo), retry_timeout, est), flush=True)
            run_pass(ip, st, todo, retry_timeout, sem, True)

    def print_stats(ip, st):
        kinds = Counter(k for k, _ in st.inconc.values())
        errs = kinds["resource"] + kinds["other"]
        print("[stats] {}: open={} closed={} timeout={} unreachable={} error={}".format(
            ip, len(st.open_ports), st.refused, kinds["timeout"], kinds["unreach"], errs))
        if errs:
            names = Counter(d for k, d in st.inconc.values() if k in ("resource", "other"))
            print("[!] {}: {} ports could NOT be tested ({}): results are INCOMPLETE. "
                  "Lower -t or raise ulimit -n".format(
                      ip, errs, ", ".join("{} x{}".format(n, c) for n, c in names.items())))
        if st.recovered:
            print("[!] {}: {} open ports were lost in the first pass and recovered by the retry: "
                  "the link/proxy drops or delays connections. Lower -t and/or raise --timeout".format(
                      ip, st.recovered))

    for idx, (orig, ip) in enumerate(targets, 1):
        if from_file:
            with lock:
                print("\n[{}/{}] Target {} ({})".format(idx, len(targets), orig, ip))
        st = HostState()
        states[ip] = st
        run_pass(ip, st, scan_ports, args.timeout)
        retry_host(ip, st)
        print_stats(ip, st)

    t2 = datetime.now()
    print("Port scan completed in " + str(t2 - t1))
    print("-" * 60)

    # Riepilogo
    for st in states.values():
        st.open_ports.sort()

    if from_file:
        print("Open ports per host:")
        for orig, ip in targets:
            st = states[ip]
            if st.open_ports:
                res = ",".join(map(str, st.open_ports))
            elif st.aborted.is_set():
                res = "- (skipped: down/filtered?)"
            else:
                res = "-"
            print("  {:<16} {}".format(ip, res))
        print("-" * 60)

    all_ports = sorted({p for st in states.values() for p in st.open_ports})
    ports_str = ",".join(map(str, all_ports))
    # Sotto proxychains con proxy_dns gethostbyname() restituisce IP fittizi
    # (224.x.x.x) validi solo dentro questo processo: a nmap, che e' un altro
    # processo, si passa quindi il target originale e non l'IP risolto.
    nmap_target = (lambda orig, ip: orig) if proxied else (lambda orig, ip: ip)
    live_ips = [nmap_target(o, ip) for o, ip in targets if states[ip].open_ports]

    # Comando nmap suggerito (--open sempre presente).
    # Con proxychains: prefisso proxychains + -sT (connect scan; i SYN scan
    # usano raw socket e non passerebbero dal proxy)
    prefix = "proxychains -q " if proxied else ""
    scan_type = "-sT " if proxied else ""
    # Percorsi relativi alla directory di lancio (nessun chdir): il comando
    # mostrato e' identico a quello eseguito e si puo' copiare e lanciare a mano
    out_path = shlex.quote(os.path.join(label, out_name))
    live_path = os.path.join(label, LIVE_HOSTS_FILE)
    if from_file:
        nmap = "{pre}nmap -p{ports} {st}-sV -sC -T5 -Pn -oA {out} --open -iL {lf}".format(
            pre=prefix, ports=ports_str, st=scan_type, out=out_path, lf=shlex.quote(live_path))
    else:
        nmap = "{pre}nmap -p{ports} {st}-sV -sC -T5 -Pn -oA {out} --open {ip}".format(
            pre=prefix, ports=ports_str, st=scan_type, out=out_path,
            ip=nmap_target(*targets[0]))

    # Comando eseguito davvero: identico a quello mostrato, ma con il nome reale
    # del binario proxychains trovato nel PATH
    nmap_run = nmap
    if proxied:
        nmap_run = proxychains_binary() + nmap[len("proxychains"):]

    if not all_ports:
        print("[!] Nessuna porta aperta trovata: nessuna scansione nmap suggerita")
        return

    print("Threader3000 recommends the following Nmap scan:")
    print("*" * 60)
    print(nmap)
    print("*" * 60)

    # Nmap Integration: unica domanda, poi lo script termina
    if args.force:
        print("[-f] Avvio automatico della scansione nmap suggerita")
    else:
        try:
            answer = input("Run the suggested Nmap scan? [y/N]: ").strip().lower()
        except EOFError:   # stdin non interattivo e niente -f: non lanciare nmap
            print()
            return
        if answer not in ("y", "yes", "s", "si", "sì"):
            return

    try:
        os.makedirs(label)
    except FileExistsError as e:
        print(e)
        sys.exit(1)

    if from_file:
        with open(live_path, "w") as f:
            f.write("\n".join(live_ips) + "\n")
    os.system(nmap_run)
    print("-" * 60)
    print("Combined scan completed in " + str(datetime.now() - t1))


def main():
    args = build_parser().parse_args()
    run_scan(args)


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\nGoodbye!")
        quit()
