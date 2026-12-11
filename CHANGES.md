# Changes from the original Threader3000

Fork of [dievus/threader3000](https://github.com/dievus/threader3000) v1.0.7 (GNU GPLv3).
Script: `threader3000_cli.py`. Everything below is new compared with the original.

## Overview

| Area | Original | This fork |
|---|---|---|
| Input | one target typed at an interactive prompt | `-i` IP/hostname **or file** of targets, no prompt |
| Targets | one | many, scanned one after another |
| Ports | always 1-65535, in order | 1-65535 or `--top-ports N` (by frequency) |
| Reliability | silent port loss on timeouts/errors | error classes, retries, per-host stats |
| Nmap | fixed `-T4`, menu with 3 choices | `-T5 --open`, one `[y/N]` question or `-f` |
| Proxy | none | automatic proxychains detection |

## New features

### Command-line interface
- All input comes from arguments; the startup prompt and the 1 s banner delay are gone.
- `-h` shows each option with its default, plus short notes on Nmap, Proxychains and usage examples.

### Multi-target input (`-i`)
- `-i 10.10.10.5` for a single IP or hostname, `-i targets.txt` for a list (one target per line), like `nmap -iL`.
- Blank lines and lines starting with `#` are ignored; hostnames are resolved; duplicate IPs are scanned once; unresolvable entries are skipped with a warning.
- Hosts are scanned sequentially on a single thread pool, created once and reused.
- Per-host progress (`[2/5] Target ...`), `IP: port N is open` live output, and a final table of open ports per host.

### Options
| Option | Purpose | Default |
|---|---|---|
| `-i TARGET\|FILE` | single target or file of targets (required) | - |
| `-t N` | number of threads | 200 |
| `--timeout SEC` | per-port connection timeout | 0.3 |
| `-r N` | retries for ports that timed out or errored | 1 |
| `-c N` | give up on a host after N non-open ports with none open | off |
| `--top-ports N` | scan only the N most common TCP ports | all ports |
| `-o NAME` | output folder / nmap file prefix (subfolders allowed, e.g. `nmap/10.0.0.1`) | input file name or IP |
| `-f` | run the suggested Nmap scan without asking | ask |

### Top ports (`--top-ports N`)
- Same idea as `nmap --top-ports`: same port set, tested in descending frequency order.
- Read directly from nmap's `nmap-services` (`$NMAPDIR` and standard paths on Linux, macOS, Windows); verified identical to nmap's own selection for 17 values of N. Falls back to asking `nmap` itself if the file is not found.
- The banner shows the source and how long resolving took.

### Early abort on dead/filtered hosts (`-c N`)
- Stops scanning a host after N closed/filtered ports with no open port found.
- Reports the refused (RST, host alive) vs timeout split to tell "up but closed" from "down or firewalled".
- Works best with `--top-ports`, since common ports are tested first.

### Nmap integration
- Suggested command: `nmap -p<ports> -sV -sC -T5 -Pn -oA <out> --open <target>`; `--open` always included.
- With a file input the command uses `-iL <out>/live_hosts.txt`, a file containing only hosts with at least one open port. Ports are the union of those found.
- The command shown is exactly the one executed (full paths, no `chdir`), so it can be copy-pasted. Paths with spaces are quoted.
- The 3-option menu is replaced by a single `[y/N]` question; the script ends afterwards. `-f` skips it. Nothing is launched when no open port was found.
- Output folders may include subfolders and are created as needed (`-o nmap/IP` gives `nmap/IP/IP.nmap`).

### Proxychains support
- Detected automatically (`LD_PRELOAD` / `DYLD_INSERT_LIBRARIES`), no option needed.
- The suggested command becomes `proxychains -q nmap -p... -sT ...`: `-sT` because SYN scans bypass the proxy.
- The printed command always says `proxychains`; the executed binary is looked up in `PATH` (`proxychains4`, then `proxychains`).
- Nmap receives the original target instead of the resolved IP, because `proxy_dns` returns fake IPs valid only in the Python process.
- A warning suggests lowering `-t` when going through a proxy.

## Reliability fixes

These address ports that were silently missed, most visibly with many threads or several targets.

- **Worker threads can no longer die.** In the original, `socket.socket()` sat outside the `try`; running out of file descriptors killed the thread and dropped the port. Every attempt now returns a classified result and never raises.
- **Errors are no longer lumped together.** Results are classified as open, refused (RST), timeout, unreachable, local resource exhaustion (`EMFILE`, `ENOBUFS`, `EADDRNOTAVAIL`, ...) or other.
- **Retry pass (`-r`).** Timed-out and errored ports are re-tested with a longer timeout (at least 1.5 s). The first pass uses 0.3 s, which can never benefit from the kernel's SYN retransmission (about 1 s), so one lost SYN meant one lost open port. If local resources ran out, the retry also runs with lower concurrency.
- **File descriptor limit.** `ulimit -n` is raised automatically when too low for the thread count; if that is not possible, threads are reduced with a warning instead of losing ports.
- **Per-host stats.** Each host ends with `[stats] open= closed= timeout= unreachable= error=`, plus warnings when ports could not be tested or when open ports were lost in the first pass and recovered by the retry (a sign the link or proxy is dropping connections).
- **Sockets always closed** in a `finally` block (the original called `close()` on the return value of `connect()`, which is `None`).
- **No open port found:** no `-p` with an empty list is suggested.
- **Non-interactive runs:** a closed stdin without `-f` just exits instead of raising `EOFError`.

## Removed or changed behaviour

- Interactive target prompt, `time.sleep(1)` and the "run another scan" / "exit" menu entries removed.
- Nmap timing `-T4` is now `-T5`; the combined-scan "press enter to quit" prompt is gone.
- Output folder is no longer forced to the raw target name; `-o` sets it.
- Unused imports (`signal`) removed; the global `socket.setdefaulttimeout` replaced by a per-connection timeout.

## Known limits

- TCP connect scan only (no UDP).
- Behind a proxy, Python's timeout does not fully govern: proxychains' own `tcp_connect_time_out` / `tcp_read_time_out` apply, so lowering `-t` matters more than raising `--timeout`.
- The retry pass re-tests every port that timed out. On a host that drops most ports, a full 1-65535 scan with 500 threads adds roughly 3 minutes per host; use `--top-ports` or `-r 0` to avoid it.
- Retry recovery was tested against simulated packet loss, not a real network.
