"""
EN: Presence-correlated exfiltration detection — the signal nobody uses.
    Every security tool on earth asks "what left the machine?". None asks
    "was a human even there when it left?". Yet that single bit splits
    the world in two:

      * 5 MB to an AI provider WHILE you type     = you, using your tools
      * 5 MB to the same provider while you are in a meeting, screen
        locked, hands off for an hour                          = something
        else is acting in your name

    Malware, rogue agents and compromised extensions share one structural
    weakness: they do not need you. Legitimate interactive tools almost
    always fire within seconds of your input.

    This module reads OS input-idle time WITHOUT privileges:
      macOS   IOHIDSystem HIDIdleTime via ioreg (nanoseconds)
      Windows GetLastInputInfo via ctypes user32
      Linux   xprintidle when present, X11 idle otherwise undetectable
              (honest degradation: verdict becomes "unknown", never guessed)

    The correlator then grades outbound flows:
      idle < 30 s      -> "interactive"   (user-driven, baseline noise)
      idle 30-300 s    -> "ambient"       (weak signal)
      idle > 300 s     -> "unattended"    (strong exfil precondition)

    Design honesty: presence is evidence, not verdict — backup agents and
    cloud sync also fire unattended. The alert always says exactly why it
    fired and asks the user to confirm or dismiss.

FR: Détection d'exfiltration corrélée à la présence — le signal que
    personne n'utilise. Tous les outils demandent « qu'est-ce qui sort ? »,
    aucun ne demande « y avait-il un humain devant la machine ? ». Pourtant
    ce bit unique sépare le monde en deux : 5 Mo vers une API IA pendant
    que tu tapes = toi ; les mêmes 5 Mo pendant ta réunion = autre chose
    agit en ton nom. Malwares, agents voyous et extensions compromises
    partagent une faiblesse structurelle : ils n'ont pas besoin de toi.
    Lecture de l'idle time SANS privilèges (IOHID macOS, GetLastInputInfo
    Windows, xprintidle Linux), dégradation honnête = « unknown ».
"""

from __future__ import annotations

import ctypes
import re
import subprocess
import threading
import time
from collections import deque

INTERACTIVE_S = 30.0
AMBIENT_S = 300.0

# EN: Rolling evidence window for per-(process, destination) upload totals.
#     grade() is fed ONE PACKET AT A TIME, so the bytes must be accumulated
#     here or the alert can only ever report a single packet's size (#160).
#     One bucket per second over ten minutes: bounded memory, long enough
#     to cover the "unattended" horizon (idle > 300 s).
# FR: Fenêtre glissante de preuve pour les totaux d'upload par
#     (processus, destination). grade() reçoit UN PAQUET À LA FOIS, les
#     octets doivent donc être accumulés ici sinon l'alerte ne peut jamais
#     rapporter que la taille d'un paquet (#160). Un seau par seconde sur
#     dix minutes : mémoire bornée, assez long pour l'horizon « unattended ».
FLOW_WINDOW_S = 600

# EN: Minimum windowed upload for a NON-AI destination before presence
#     grading is worth an alert ("mass upload" trigger from
#     docs/deep-signals.md). AI destinations keep the zero floor: any
#     unattended byte to them is already sensitive.
# FR: Upload cumulé minimal vers une destination NON-IA avant qu'une note
#     de présence vaille une alerte (déclencheur « upload massif » de
#     docs/deep-signals.md). Les destinations IA gardent un seuil nul :
#     tout octet envoyé en leur absence est déjà sensible.
NONAI_MIN_B = 256 * 1024

# EN: Same idea for AI destinations: single API REQUESTS are not uploads,
#     so a small floor keeps ordinary prompts silent while real sends
#     alert. Severity bands then rank uploads: warning once past the
#     floor, critical at 1 MB; a warning already emitted re-fires as
#     critical so the alert always carries the real accumulated size
#     (issue #160).
# FR: Même idée pour les destinations IA : une REQUÊTE API n'est pas un
#     upload, un petit plancher garde les prompts ordinaires silencieux
#     tandis que les vrais envois alertent. Les bandes de sévérité
#     classent ensuite les uploads : warning après le plancher, critique
#     à 1 Mo ; un warning déjà émis se réémet en critique pour que
#     l'alerte porte toujours la taille réellement accumulée (#160).
AI_MIN_B = 32 * 1024
CRIT_B = 1024 * 1024

# EN: Idle-probe result TTL. On macOS each probe spawns `ioreg` (35-40 ms
#     synchronously): uncached, every AI-dest packet stalled the event
#     loop (#161). A 2 s TTL loses nothing, the classes cut at 30/300 s.
# FR: Durée de vie du résultat de la sonde d'inactivité. Sur macOS chaque
#     sonde lance `ioreg` (35-40 ms en synchrone) : sans cache, chaque
#     paquet vers une destination IA figeait la boucle (#161). Un TTL de
#     2 s ne perd rien, les classes coupent à 30/300 s.
IDLE_CACHE_S = 2.0

# EN: Bound on tracked (process, destination) pairs: a flood of fresh
#     pairs evicts the map rather than growing forever.
# FR: Borne des couples (processus, destination) suivis : un déluge de
#     couples nouveaux vide la map plutôt que de croître sans fin.
MAX_TRACKED_FLOWS = 2000


def _idle_macos() -> float | None:
    try:
        out = subprocess.run(
            ["ioreg", "-c", "IOHIDSystem"], check=False,
            capture_output=True, text=True, timeout=4).stdout
        m = re.search(r"HIDIdleTime\"\s*=\s*(\d+)", out)
        if m:
            return int(m.group(1)) / 1e9          # EN: nanoseconds / FR: nanosecondes
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def _idle_windows() -> float | None:
    try:
        class LASTINPUTINFO(ctypes.Structure):
            _fields_ = [("cbSize", ctypes.c_uint), ("dwTime", ctypes.c_uint)]
        lii = LASTINPUTINFO()
        lii.cbSize = ctypes.sizeof(LASTINPUTINFO)
        if ctypes.windll.user32.GetLastInputInfo(ctypes.byref(lii)):
            millis = ctypes.windll.kernel32.GetTickCount() - lii.dwTime
            return max(0.0, millis / 1000.0)
    except (OSError, AttributeError, ValueError):
        pass
    return None


def _idle_linux() -> float | None:
    try:
        out = subprocess.run(["xprintidle"], capture_output=True,
                             text=True, timeout=3, check=False).stdout.strip()
        if out.isdigit():
            return int(out) / 1000.0
    except (OSError, subprocess.TimeoutExpired):
        pass
    return None


def idle_seconds(sysname: str) -> float | None:
    """EN: Seconds since the last human input, None when undetectable.
    FR: secondes depuis la dernière entrée humaine, None si indétectable."""
    if sysname == "Darwin":
        return _idle_macos()
    if sysname == "Windows":
        return _idle_windows()
    if sysname == "Linux":
        return _idle_linux()
    return None


def classify(idle: float | None) -> str:
    """EN: Presence class. FR: classe de présence."""
    if idle is None:
        return "unknown"
    if idle < INTERACTIVE_S:
        return "interactive"
    if idle < AMBIENT_S:
        return "ambient"
    return "unattended"


class PresenceWatch:
    """EN: Correlator — grades sensitive outbound events with presence
    evidence and emits UNATTENDED_EXFIL alerts (deduped per process).
    FR: corrélateur — note les événements sortants sensibles avec la preuve
    de présence et émet des alertes UNATTENDED_EXFIL dédupliquées."""

    def __init__(self, sysname: str, idle_probe=idle_seconds) -> None:
        self.sysname = sysname
        self._probe = idle_probe
        self.enabled = True
        self._lock = threading.Lock()
        self._alerted: dict[str, float] = {}
        self._stats = {"interactive": 0, "ambient": 0, "unattended": 0, "unknown": 0}
        # EN: (proc, dest) → per-second byte buckets for the rolling
        #     FLOW_WINDOW_S window / FR: seaux d'octets par seconde
        self._flows: dict[tuple[str, str], deque] = {}
        # EN: (monotonic ts, idle value) probe cache / FR: cache de la sonde
        self._idle_cache: tuple[float, float | None] = (0.0, None)

    def _idle(self) -> float | None:
        """EN: Cached idle probe: at most one OS read per IDLE_CACHE_S.
        FR: Sonde d'inactivité cachée, au plus une lecture OS par
        IDLE_CACHE_S."""
        ts = time.monotonic()
        with self._lock:
            if ts - self._idle_cache[0] < IDLE_CACHE_S:
                return self._idle_cache[1]
        idle = self._probe(self.sysname)
        with self._lock:
            self._idle_cache = (ts, idle)
        return idle

    def grade(self, process_name: str, dest_desc: str,
              bytes_out: int, now: float | None = None,
              min_bytes: int = 0) -> dict | None:
        """EN: Grade one outbound packet. Its bytes join the rolling
        per-(process, destination) window, then the WINDOWED TOTAL is
        graded against `min_bytes` (0 for sensitive AI destinations, a
        floor for generic "mass upload" coverage). Returns an alert dict
        when the machine is unattended, else None (stats accumulate).
        The per-process dedup runs BEFORE the idle probe so a deduped
        flood costs a dict lookup, not a subprocess (#161).
        FR: noter un paquet sortant. Ses octets rejoignent la fenêtre
        glissante par (processus, destination), puis le TOTAL fenêtré est
        comparé à `min_bytes`. Alerte si machine inoccupée, sinon None.
        La déduplication par processus passe AVANT la sonde d'inactivité :
        un déluge dédupliqué coûte une recherche de dict, pas un
        sous-processus (#161)."""
        if not self.enabled:
            return None
        now = time.time() if now is None else now
        key = process_name.lower()
        fkey = (key, dest_desc)
        with self._lock:
            # EN: deduped process? Skip the probe entirely, unless the
            #     flow later crosses the critical band, checked below.
            # FR: processus dédupliqué : on saute la sonde, sauf si le
            #     flux franchit ensuite la bande critique (voir plus bas).
            prev = self._alerted.get(key)
            deduped = prev is not None and now - prev[0] < 3600
            if fkey not in self._flows:
                if len(self._flows) >= MAX_TRACKED_FLOWS:
                    self._flows.clear()
                self._flows[fkey] = deque()
            dq = self._flows[fkey]
            second = int(now)
            if dq and dq[-1][0] == second:
                dq[-1] = (second, dq[-1][1] + bytes_out)
            else:
                dq.append((second, bytes_out))
                if len(dq) > FLOW_WINDOW_S + 1:
                    dq.popleft()
            cutoff = second - FLOW_WINDOW_S
            while dq and dq[0][0] <= cutoff:
                dq.popleft()
            total = sum(b for _, b in dq)
        if total < min_bytes:
            return None
        if deduped and not (prev[1] == "warning" and total >= CRIT_B):
            return None
        idle = self._idle()
        cls = classify(idle)
        band = "critical" if total >= CRIT_B else "warning"
        with self._lock:
            self._stats[cls] += 1
            if cls != "unattended":
                return None
            # EN: Re-emit on band upgrade so a growing upload reports its
            #     real size instead of staying a first-packet "0.0 MB"
            #     warning for the whole hour (#160).
            # FR: Réémission à la montée de bande pour qu'un upload qui
            #     grossit rapporte sa taille réelle au lieu de rester un
            #     warning « 0.0 MB » du premier paquet pendant une heure.
            self._alerted[key] = (now, band)
        mb = total / (1024 * 1024)
        idle_min = (idle or 0) / 60
        return {
            "type": "UNATTENDED_EXFIL",
            "severity": "critical" if mb >= 1 else "warning",
            "message": f"{process_name} sent {mb:.1f} MB to {dest_desc} while you were away "
                       f"({idle_min:.0f} min without input) — legitimate tools fire when you type, "
                       f"this did not. Presence is evidence, not verdict: confirm or dismiss.",
            "details": {"process": process_name, "dest": dest_desc,
                        "bytes_out": total, "idle_seconds": idle,
                        "presence": cls},
        }

    def status(self) -> dict:
        idle = self._idle()
        with self._lock:
            return {"enabled": self.enabled,
                    "current_idle_s": idle,
                    "presence": classify(idle),
                    "flow_classes": dict(self._stats)}
