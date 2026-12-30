"""
Wiretap — interactive ask-on-first-connect (Linux NFQUEUE) / demande
interactive à la première connexion (NFQUEUE Linux).

EN: The honest user-mode slice of "ask before letting a new outbound flow
    out" — no kernel driver needed on Linux thanks to NFQUEUE: packets
    matching an iptables rule are handed to a user-space verdict socket
    that can ACCEPT or DROP them. We divert the FIRST outbound packet of
    each unseen (process, remote_ip, remote_port, proto) flow into queue 7, hold it
    pending the analyst's decision via the API, then apply the verdict.
    Decisions persist per flow-key for the session, so only the first
    packet of each flow ever waits.

      * opt-in only: enable via settings ask_enabled=1 — needs Linux,
        root (CAP_NET_ADMIN) and iptables; the NFQUEUE client is the
        PURE-PYTHON `nfqueue.py` in this package, so there is nothing
        else to install
      * iptables rule installed: `OUTPUT -j NFQUEUE --queue-num 7` minus
        exemptions for loopback/LAN (the API itself must stay reachable)
      * timeout policy `ask_timeout`: after N seconds with no verdict the
        packet is dropped (secure default) or accepted (ask_failopen=1)
      * each held packet waits on its own waiter thread, so a stalled
        flow never blocks the verdict loop for other connections
      * flows the user already ruled on go straight through — this is
        ask-on-first-connect, not ask-every-packet

    This is REAL verdict power (Little-Snitch-style): the connection is
    genuinely suspended until you answer. Platform scope: Linux only;
    Windows/macOS need the kernel callout / NetworkExtension tracks
    (contrib/) — reported honestly by available().

FR: La tranche user-mode honnête du « demander avant de laisser sortir un
    nouveau flux » — sans driver noyau sous Linux grâce à NFQUEUE : les
    paquets matchés par iptables sont remis à un socket de verdict
    user-space qui les ACCEPTe ou les DROPpe. On détourne le PREMIER
    paquet sortant de chaque flux (ip, port, proto) inconnu vers la file 7
    via `nfqueue.py` (pur Python, rien à installer), on le gèle en
    attendant le verdict de l'analyste via l'API, puis on applique.
    Opt-in uniquement (Linux + root + iptables). Politique de timeout :
    drop par défaut (ask_failopen=1 pour accepter). Chaque paquet retenu
    a son propre thread d'attente — un flux gelé ne bloque pas les autres.
    Linux seulement — Windows/macOS passent par les pistes noyau
    (contrib/).
"""

from __future__ import annotations

import ipaddress
import logging
import shutil
import subprocess
import os
import platform
import threading
import time
from collections.abc import Callable

from procutils import spawn_kwargs

logger = logging.getLogger(__name__)

_QUEUE_NUM = 7
_MAX_PENDING = 512
# EN: Cap on remembered verdicts — long-running hosts see endless fresh
#     (ip, port) pairs via ephemeral ports, so keep only the most recent
#     decisions (dict order = insertion order).
# FR: Borne des verdicts retenus — un hôte longue durée voit défiler des
#     paires (ip, port) sans fin via les ports éphémères ; on ne garde que
#     les décisions récentes (ordre du dict = ordre d'insertion).
_MAX_DECIDED = 65_536
_DEFAULT_TIMEOUT = 15.0


def available() -> tuple[bool, str]:
    """EN: Linux + root + iptables — the NFQUEUE client is pure Python
    (nfqueue.py) so no extra package is needed anymore.
    FR: Linux + root + iptables — le client NFQUEUE est en pur Python
    (nfqueue.py), aucun paquet supplémentaire requis."""
    if platform.system().lower() != "linux":
        return False, "NFQUEUE is linux-only (windows/macOS need kernel " \
                      "callouts — see contrib/)"
    if os.geteuid() != 0:
        return False, "needs root (CAP_NET_ADMIN) for iptables + NFQUEUE"
    if shutil.which("iptables") is None:
        return False, "iptables binary not found"
    if os.path.exists("/proc/net/if_inet6") and not shutil.which("ip6tables"):
        return False, "IPv6 enabled but ip6tables binary not found"
    return True, ""


def _rules(exempt, include_lan):
    # EN: Populate our private chains before attaching them. RETURN resumes
    # the caller's OUTPUT policy. Never insert exemptions directly in OUTPUT.
    # FR: Préparer les chaînes privées avant de les raccorder. RETURN reprend
    # le traitement dans OUTPUT sans court-circuiter les règles existantes.
    chain = "WIRETAP_ASK"
    tables = [("iptables", 4, ["127.0.0.0/8"], ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"])]
    if os.path.exists("/proc/net/if_inet6"):
        tables.append(("ip6tables", 6, ["::1/128"], ["fc00::/7", "fe80::/10"]))
    for tool, version, local, private in tables:
        cmd = [tool, "-w", "3"]
        yield cmd + ["-N", chain]
        append = cmd + ["-A", chain]
        yield append + ["-o", "lo", "-j", "RETURN"]
        if not include_lan:
            local.extend(private)
        local.extend(ip for ip in exempt if ipaddress.ip_network(ip).version == version)
        for ip in dict.fromkeys(local):
            yield append + ["-d", ip, "-j", "RETURN"]
        for proto in (["-p", "tcp", "--syn"], ["-p", "udp"]):
            yield append + proto + ["-m", "conntrack", "--ctstate", "NEW",
                                    "-j", "NFQUEUE", "--queue-num", str(_QUEUE_NUM)]
    for tool, *_ in tables:
        yield [tool, "-w", "3", "-A", "OUTPUT", "-j", chain]


class AskMode:
    """EN: Owns the NFQUEUE verdict loop + pending-flow table.
    FR: Gère la boucle de verdict NFQUEUE + la table des flux en attente."""

    def __init__(self, on_ask: Callable[[dict], None],
                 timeout: float = _DEFAULT_TIMEOUT,
                 failopen: bool = False,
                 proc_lookup: Callable[[int, str], tuple] | None = None):
        self._on_ask = on_ask                # EN: emit ASK_VERDICT alert / FR: émet l'alerte
        # EN: socket→process resolver (the sniffer's ConnectionTable); it makes
        #     verdicts application-aware: the decided key carries the process
        #     name, so two apps hitting the same endpoint get independent
        #     permissions (issue #158). None → proc slot stays "".
        # FR: résolveur socket→processus (la ConnectionTable du sniffer) qui
        #     rend les verdicts application-aware : la clé de décision porte
        #     le nom du processus, donc deux apps vers le même endpoint ont
        #     des permissions indépendantes (issue #158). None → case vide.
        self._proc_lookup = proc_lookup
        self._timeout = max(3.0, min(float(timeout), 120.0))
        self._failopen = failopen
        self._nfq = None                     # EN: NfqSocket / FR: NfqSocket
        self._thread: threading.Thread | None = None
        self._lifecycle = threading.RLock()
        self._error = ""
        self._running = False
        # EN: flow-key → [event, packet_id, ts] pending verdict;
        #     decided flow-key → allow verdict
        # FR: clé de flux → [event, id du paquet, ts] en attente ;
        #     clé décidée → verdict
        self._pending: dict[tuple, list] = {}
        self._decided: dict[tuple, bool] = {}
        self._lock = threading.Lock()
        self._rule_installed = False
        # EN: Rules planted by the last successful start() — needed so
        #     stop() can remove the complete set, not just the queue jump.
        # FR: Règles posées par le dernier start() réussi — nécessaire pour
        #     que stop() retire l'ensemble complet, pas seulement le saut.
        self._installed: list[list[str]] = []
        # EN: IPs exempted from diversion at start (whitelist — "allow
        #     always" verdicts). Bounded; their delete-mirrors ride in
        #     _installed like every other rule.
        # FR: IPs exemptées du détournement au start (whitelist — verdicts
        #     « autoriser toujours »). Bornées ; leurs suppressions miroir
        #     voyagent dans _installed comme les autres règles.
        self._exempt: list[str] = []

    # ── lifecycle / cycle de vie ──────────────────────────────────────────

    def configure(self, timeout: float | None = None,
                  failopen: bool | None = None) -> None:
        """EN: Live-update timeout / fail-open policy from settings — takes
            effect on the next pending flow (no restart needed).
        FR: Met à jour à chaud timeout / fail-open depuis les réglages —
            effet au prochain flux en attente (pas de redémarrage)."""
        if timeout is not None:
            try:
                self._timeout = max(3.0, min(float(timeout), 120.0))
            except (TypeError, ValueError):
                pass
        if failopen is not None:
            self._failopen = bool(failopen)

    def start(self, exempt_ips: list | None = None, *, include_lan=False) -> tuple[bool, str]:
        with self._lifecycle:
            if self._running:
                return not self._error, self._error
            if self._installed:
                self.stop()
                if self._installed:
                    return False, self._error
            ok, self._error = self._start(exempt_ips, include_lan)
            return ok, self._error

    def _start(self, exempt_ips, include_lan):
        ok, why = available()
        if not ok:
            return False, why
        # EN: Exempt IPs end up as `iptables -d <value>` argv — even
        #     without a shell, a crafted value could smuggle extra
        #     iptables flags. Only literal addresses/prefixes pass.
        # FR: Les IP exemptées deviennent `iptables -d <valeur>` — même
        #     sans shell, une valeur forgée pourrait injecter des options
        #     iptables. Seules des adresses/préfixes littéraux passent.
        self._exempt = []
        for ip in (exempt_ips or [])[:64]:
            try:
                # EN: store the PARSER-PRODUCED form — the argv value is a
                #     normalized CIDR literal, not the raw input string.
                # FR: on stocke la forme NORMALISÉE par le parseur — la
                #     valeur argv est un littéral CIDR, pas l'entrée brute.
                self._exempt.append(
                    str(ipaddress.ip_network(str(ip), strict=False)))
            except ValueError:
                continue

        from .nfqueue import NfqSocket
        try:
            self._nfq = NfqSocket(_QUEUE_NUM)
            self._nfq.open()
            self._nfq.bind_queue()
        except Exception as e:                     # noqa: BLE001
            try:
                if self._nfq is not None:
                    self._nfq.close()
            finally:
                self._nfq = None
            return False, f"nfqueue bind failed: {e}"
        try:
            for cmd in _rules(self._exempt, include_lan):
                subprocess.run(cmd, check=True, timeout=10, capture_output=True,
                               text=True, **spawn_kwargs())
                self._installed.append(cmd)
            self._rule_installed = True
            self._running = True
            self._thread = threading.Thread(target=self._run, args=(self._nfq,),
                                            daemon=True, name="wiretap-askmode")
            self._thread.start()
        except (OSError, subprocess.SubprocessError, RuntimeError) as e:
            self.stop()
            detail = getattr(e, "stderr", None) or str(e)
            suffix = f" ({self._error})" if self._error else ""
            return False, f"Ask startup failed: {str(detail).strip()[:300]}{suffix}"
        return True, ""

    def _run(self, listener) -> None:
        try:
            while self._running and self._nfq is listener:
                for pid, payload in listener.recv_packets(0.5):
                    if not self._running or self._nfq is not listener:
                        return
                    self._handle(pid, payload)
        except Exception as e:
            with self._lifecycle:
                if self._nfq is listener:
                    self.stop()
                    self._error = f"NFQUEUE stopped: {e} {self._error}".strip()
                    logger.warning("%s", self._error)

    @staticmethod
    def _rollback_rules(inserted, *, serving=False):
        # EN: Invert only successful operations. Detach first, delete chains last.
        # FR: Annuler uniquement les opérations réussies, détacher avant de supprimer.
        remaining = []
        for offset, cmd in enumerate(reversed(inserted)):
            rm = [{"-N": "-X", "-A": "-D", "-I": "-D"}.get(a, a) for a in cmd]
            try:
                subprocess.run(rm, timeout=10, check=True, capture_output=True,
                               **spawn_kwargs())
            except (OSError, subprocess.SubprocessError) as exc:
                logger.warning("Ask cleanup failed: %s", exc)
                # EN: Keep the listener and rules intact if still attached.
                # FR: Conserver le lecteur et les règles si la file reste reliée.
                if serving and "OUTPUT" in cmd:
                    return inserted[:len(inserted) - offset] + remaining[::-1]
                remaining.append(cmd)
        return remaining[::-1]

    def stop(self) -> None:
        with self._lifecycle:
            serving = bool(self._running and self._thread and self._thread.is_alive()
                           and self._thread is not threading.current_thread())
            self._installed = self._rollback_rules(self._installed, serving=serving)
            if serving and any("OUTPUT" in cmd for cmd in self._installed):
                self._error = "Ask still attached. Retry disabling Ask before exiting."
                return
            self._rule_installed = any("OUTPUT" in cmd for cmd in self._installed)
            self._error = "Ask rule cleanup incomplete" if self._installed else ""
            self._running = False
            if self._thread and self._thread.is_alive() and self._thread is not threading.current_thread():
                self._thread.join(timeout=1)
            self._thread = None
            with self._lock:
                pending = list(self._pending.values())
                self._pending.clear()
                self._decided.clear()
            for ent in pending:
                ent[0].set()
                self._verdict(ent[1], self._failopen)
            if self._nfq is not None:
                self._nfq.close()
                self._nfq = None

    # ── verdict path / chemin du verdict ─────────────────────────────────

    @staticmethod
    def _flow_key(payload: bytes) -> tuple | None:
        """EN: Extract (remote_ip, remote_port, proto) from the raw IPv4/6
        packet payload NFQUEUE hands us — only TCP/UDP outbound matters.
        FR: Extrait (ip, port, proto) du paquet brut NFQUEUE — TCP/UDP
        sortants seulement."""
        try:
            ver = payload[0] >> 4
            if ver == 4:
                ihl = (payload[0] & 0x0F) * 4
                proto = payload[9]
                dst = ".".join(str(b) for b in payload[16:20])
                l4 = payload[ihl:]
            elif ver == 6:
                proto = payload[6]
                dst = str(ipaddress.IPv6Address(payload[24:40]))
                l4 = payload[40:]
            else:
                return None
            if proto == 6:
                sport = int.from_bytes(l4[0:2], "big")
                dport = int.from_bytes(l4[2:4], "big")
                # EN: only SYN (first) packets get asked; the rest of the
                #     handshake rides the stored decision.
                # FR: seuls les SYN (premiers paquets) interrogent ; le
                #     reste du handshake suit la décision stockée.
                if len(l4) > 13 and not (l4[13] & 0x02):
                    return None
                return (dst, dport, "TCP", sport)
            if proto == 17:
                sport = int.from_bytes(l4[0:2], "big")
                dport = int.from_bytes(l4[2:4], "big")
                return (dst, dport, "UDP", sport)
        except (IndexError, ValueError):
            return None
        return None

    def _handle(self, pid: int, payload: bytes) -> None:
        """EN: One diverted packet: apply the stored verdict, accept when
        not askable, or park it on a per-flow waiter thread.
        FR: Un paquet détourné : applique le verdict stocké, accepte s'il
        n'est pas interrogable, ou le gare sur un thread d'attente."""
        try:
            raw = self._flow_key(payload)
            if raw is None:
                self._nfq.verdict(pid, True)
                return
            dst, dport, proto, sport = raw
            # EN: Application-aware decided key (proc, ip, port, proto).
            #     An unresolved socket maps to "" and stays per-flow, so
            #     unknown processes still share one session decision.
            # FR: Clé de décision application-aware (proc, ip, port, proto).
            #     Un socket non résolu donne "" et reste par flux, les
            #     processus inconnus partagent donc une décision de session.
            proc = ""
            if self._proc_lookup is not None:
                try:
                    _pid, pname = self._proc_lookup(sport, proto)
                    proc = pname or ""
                except Exception:                    # noqa: BLE001
                    proc = ""
            key = (proc, dst, dport, proto)
            with self._lock:
                verdict = self._decided.get(key)
                if verdict is None:
                    # EN: Pending table bounded — overflow accepts
                    #     (fail-open on capacity, documented).
                    # FR: Table bornée — débordement accepte.
                    if len(self._pending) >= _MAX_PENDING:
                        verdict = True
                    else:
                        ev = threading.Event()
                        self._pending[key] = [ev, pid,
                                              time.monotonic()]
            if verdict is not None:
                self._nfq.verdict(pid, verdict)
                return
            self._on_ask({"type": "ASK_VERDICT", "remote_ip": dst,
                          "remote_port": dport, "proto": proto,
                          "process": proc or None, "src_port": sport,
                          "timeout_s": int(self._timeout)})
            threading.Thread(target=self._waiter, args=(key, ev),
                             daemon=True,
                             name="wiretap-ask-waiter").start()
        except Exception:                          # noqa: BLE001
            try:
                self._nfq.verdict(pid, True)       # EN: never wedge host
            except Exception:                      # noqa: BLE001
                pass

    def _remember(self, key: tuple, allow: bool) -> None:
        """EN: Record a verdict under the lock, evicting the oldest
            quarter once the cache overflows.
        FR: Mémoriser un verdict sous le verrou, en évinçant le quart le
            plus ancien une fois le cache plein. Caller holds _lock."""
        self._decided[key] = allow
        if len(self._decided) > _MAX_DECIDED:
            for k in list(self._decided)[:_MAX_DECIDED // 4]:
                del self._decided[k]

    def _verdict(self, pkt_id: int, allow: bool) -> None:
        """EN: Emit an NFQUEUE verdict, swallowing the races a concurrent
            stop() creates by closing the socket mid-verdict.
        FR: Émettre un verdict NFQUEUE en absorbant les courses créées par
            un stop() concurrent qui ferme le socket en plein verdict."""
        try:
            if self._nfq is not None:
                self._nfq.verdict(pkt_id, allow)
        except Exception:                          # noqa: BLE001 — stop() raced
            pass

    def _waiter(self, key: tuple, ev: threading.Event) -> None:
        """EN: Holds one packet until decide() or the timeout; the recv
        loop keeps serving other flows meanwhile.
        FR: Retient un paquet jusqu'à decide() ou timeout ; la boucle de
        réception sert les autres flux pendant ce temps."""
        if ev.wait(self._timeout):
            return                                 # EN: decide() applied it
        with self._lock:
            ent = self._pending.pop(key, None)
            self._remember(key, self._failopen)
        if ent is not None:
            self._verdict(ent[1], self._failopen)

    def decide(self, remote_ip: str, remote_port: int, proto: str,
               allow: bool, process: str | None = None,
               remember: bool = True) -> bool:
        """EN: API entry — verdict for a pending flow; returns False if the
        flow already timed out. `process` narrows the match to one app's
        pending flow; when omitted the first pending flow on that endpoint
        wins (back-compat with pre-#158 callers). `remember=False` grants
        a one-shot verdict: the packet is answered but nothing is stored,
        so the next connection asks again (issue #158's "authorize once"
        case). / FR: Entrée API : verdict pour un flux en attente ; False
        si expiré. `process` cible le flux en attente d'une app ; sans lui
        le premier flux en attente sur cet endpoint gagne (rétro-compat).
        `remember=False` accorde un verdict unique : le paquet reçoit sa
        réponse mais rien n'est mémorisé, la prochaine connexion redemande."""
        tail = (remote_ip, int(remote_port), (proto or "TCP").upper())
        with self._lock:
            if process is not None:
                key = (process, *tail)
                ent = self._pending.pop(key, None)
            else:
                ent = None
                key = None
                for k in self._pending:
                    if k[1:] == tail:
                        key = k
                        break
                if key is not None:
                    ent = self._pending.pop(key, None)
            if ent is None:
                return False
            if remember:
                self._remember(key, bool(allow))
        self._verdict(ent[1], bool(allow))
        ent[0].set()
        return True

    def status(self) -> dict:
        with self._lock:
            return {"running": self._running, "error": self._error,
                    "queue": _QUEUE_NUM if self._rule_installed else None,
                    "pending": len(self._pending),
                    "decided": len(self._decided),
                    "timeout_s": self._timeout,
                    "failopen": self._failopen}
