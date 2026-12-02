#!/usr/bin/python3
# Threader3000 - Multi-threader Port Scanner
# A project by The Mayor
# v1.0.7 (modified: CLI arguments, multi-target input from file like nmap -iL)
# https://github.com/dievus/threader3000
# Licensed under GNU GPLv3 Standards.  https://www.gnu.org/licenses/gpl-3.0.en.html

import argparse
import os
import socket
import sys
import threading
from queue import Queue
from datetime import datetime

DEFAULT_THREADS = 200
SOCKET_TIMEOUT = 0.30
LIVE_HOSTS_FILE = "live_hosts.txt"

DESCRIPTION = """\
Threader3000 - scanner TCP multi-thread (connect scan, porte 1-65535).
Al termine propone (e opzionalmente lancia) una scansione nmap mirata
sulle sole porte trovate aperte.
"""

EPILOG = """\
GUIDA RAPIDA
  Input (-i)
    Un IP/hostname singolo oppure il path di un file con un target per riga
    (righe vuote e righe che iniziano con '#' ignorate, duplicati eliminati).
    Se -i e' un file il comando nmap suggerito usa -iL, come nmap.

  Thread (-t)
    Numero di thread concorrenti del connect scan. Default: {threads}.
    Piu' thread = scan piu' veloce ma piu' rumoroso/instabile su reti lente.

  Soglia porte chiuse (-c)
    Se per un host sono state testate N porte NON aperte (chiuse o filtrate)
    senza trovarne neanche una aperta, l'host viene considerato down o
    filtrato a livello di rete e la sua scansione viene interrotta.
    Il check non scatta se almeno una porta aperta e' gia' stata trovata.
    Default: disattivato (si scansionano sempre tutte le 65535 porte).
    ATTENZIONE: le porte vengono testate in ordine crescente, quindi con
    una soglia bassa (es. 1000) un host con solo porte alte aperte
    (8080, 3389, 5985...) puo' venire scartato per errore.
    Al momento dell'interruzione viene mostrato il dettaglio rifiutate
    (RST, host raggiungibile) / timeout (nessuna risposta, tipico di firewall
    o host spento), utile per distinguere i due casi.

  Output (-o)
    Nome della cartella e prefisso dei file nmap (-oA). Se omesso: nome del
    file di input senza estensione (con -i file) oppure l'IP/host (con -i singolo).
    In modalita' file, nella cartella viene scritto anche {live} con i soli
    host che hanno almeno una porta aperta, usato da nmap -iL.

  Nmap
    Il comando suggerito e' sempre: nmap -p<porte> -sV -sC -T4 -Pn --open ...

ESEMPI
  {prog} -i 10.10.10.5
  {prog} -i targets.txt
  {prog} -i targets.txt -t 500 -c 1000 -o clienteX_internal
"""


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
        "-c", "--max-closed", type=positive_int, default=None, metavar="N",
        help="interrompe la scansione di un host dopo N porte non aperte senza "
             "alcuna porta aperta trovata (default: disattivato)")
    parser.add_argument(
        "-o", "--output", default=None, metavar="NOME",
        help="nome di cartella/file di output (default: nome file di input o IP)")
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


class HostState:
    """Stato di scansione di un singolo host (condiviso tra i thread)."""

    def __init__(self):
        self.open_ports = []
        self.refused = 0     # RST: porta chiusa, host raggiungibile
        self.filtered = 0    # timeout / unreachable: nessuna risposta utile
        self.aborted = threading.Event()

    @property
    def non_open(self):
        return self.refused + self.filtered


def run_scan(args):
    socket.setdefaulttimeout(SOCKET_TIMEOUT)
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

    print("-" * 60)
    if from_file:
        print("Scanning {} targets from file {}".format(len(targets), args.input))
    else:
        print("Scanning target " + targets[0][1])
    print("Threads: {}  |  Max closed ports: {}  |  Output: {}".format(
        args.threads,
        args.max_closed if args.max_closed else "disabled",
        label))
    print("Time started: " + str(datetime.now()))
    print("-" * 60)
    t1 = datetime.now()

    def portscan(ip, port, st):
        if st.aborted.is_set():
            return
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        is_open = False
        refused = False
        try:
            s.connect((ip, port))
            is_open = True
        except ConnectionRefusedError:
            refused = True
        except OSError:  # timeout, host/network unreachable, ...
            pass
        finally:
            s.close()

        with lock:
            if is_open:
                st.open_ports.append(port)
                if from_file:
                    print("{}: port {} is open".format(ip, port))
                else:
                    print("Port {} is open".format(port))
                return
            if refused:
                st.refused += 1
            else:
                st.filtered += 1
            if (args.max_closed and not st.open_ports
                    and st.non_open >= args.max_closed
                    and not st.aborted.is_set()):
                st.aborted.set()
                print("[!] {}: {} closed/filtered ports and no open ones "
                      "(refused={}, timeout/other={}), skipping host".format(
                          ip, st.non_open, st.refused, st.filtered))

    def threader():
        while True:
            ip, port, st = q.get()
            try:
                portscan(ip, port, st)
            finally:
                q.task_done()

    q = Queue()

    # Pool di thread creato una sola volta e riusato per tutti gli host
    for _ in range(args.threads):
        t = threading.Thread(target=threader)
        t.daemon = True
        t.start()

    for idx, (orig, ip) in enumerate(targets, 1):
        if from_file:
            with lock:
                print("\n[{}/{}] Target {} ({})".format(idx, len(targets), orig, ip))
        st = HostState()
        states[ip] = st
        for port in range(1, 65536):
            q.put((ip, port, st))
        q.join()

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
    live_ips = [ip for _, ip in targets if states[ip].open_ports]

    # Comando nmap suggerito (--open sempre presente)
    if from_file:
        nmap = "nmap -p{ports} -sV -sC -T4 -Pn -oA {label} --open -iL {lf}".format(
            ports=ports_str, label=label, lf=LIVE_HOSTS_FILE)
    else:
        nmap = "nmap -p{ports} -sV -sC -T4 -Pn -oA {label} --open {ip}".format(
            ports=ports_str, label=label, ip=targets[0][1])

    if not all_ports:
        print("[!] Nessuna porta aperta trovata: nessuna scansione nmap suggerita")
        return

    print("Threader3000 recommends the following Nmap scan:")
    print("*" * 60)
    print(nmap)
    print("*" * 60)

    # Nmap Integration: unica domanda, poi lo script termina
    answer = input("Run the suggested Nmap scan? [y/N]: ").strip().lower()
    if answer not in ("y", "yes", "s", "si", "sì"):
        return

    try:
        os.mkdir(label)
        os.chdir(label)
    except FileExistsError as e:
        print(e)
        sys.exit(1)

    if from_file:
        with open(LIVE_HOSTS_FILE, "w") as f:
            f.write("\n".join(live_ips) + "\n")
    os.system(nmap)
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
