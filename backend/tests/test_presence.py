"""EN/FR: Tests présence/exfiltration."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from detection.presence import PresenceWatch, classify


def _watch(idle):
    return PresenceWatch("Darwin", idle_probe=lambda s: idle)


def test_classify():
    assert classify(None) == "unknown"
    assert classify(5) == "interactive"
    assert classify(100) == "ambient"
    assert classify(3600) == "unattended"


def test_interactive_never_alerts():
    w = _watch(2.0)
    assert w.grade("cursor", "api.anthropic.com", 5 * 1024 * 1024) is None
    assert w.status()["flow_classes"]["interactive"] == 1


def test_unattended_alerts():
    w = _watch(3600.0)
    a = w.grade("evilbuild", "api.openai.com", 5 * 1024 * 1024)
    assert a is not None
    assert a["type"] == "UNATTENDED_EXFIL"
    assert a["severity"] == "critical"                      # EN: >=1MB / FR: >=1Mo
    assert "away" in a["message"]


def test_unattended_small_volume_warning():
    w = _watch(3600.0)
    a = w.grade("suspect", "x.com", 100 * 1024)
    assert a["severity"] == "warning"


def test_dedup_per_process():
    w = _watch(3600.0)
    w.grade("evil", "x.com", 1024 * 1024)
    assert w.grade("evil", "x.com", 1024 * 1024) is None    # EN: once/hour / FR: une fois/heure


def test_ambient_no_alert_but_counted():
    w = _watch(100.0)
    assert w.grade("x", "y.com", 1024) is None
    assert w.status()["flow_classes"]["ambient"] == 1


def test_unknown_presence_no_alert():
    w = _watch(None)
    assert w.grade("x", "y.com", 10 * 1024 * 1024) is None  # EN: never guesses / FR: ne devine jamais


def test_real_probe_macos():
    from detection.presence import idle_seconds
    v = idle_seconds("Darwin")
    assert v is None or v >= 0                              # EN: real machine probe / FR: sonde réelle


def test_grade_accumulates_packet_bytes():
    """EN: grade() is fed one packet at a time; the alert must report the
    rolling per-(process, destination) total, not a single packet's size
    (issue #160). 800 packets of 1,460 B pass 1 MB → critical.
    FR: grade() reçoit un paquet à la fois ; l'alerte doit rapporter le
    total glissant par (processus, destination), pas la taille d'un seul
    paquet (#160). 800 paquets de 1 460 o dépassent le Mo → critique."""
    w = _watch(3600.0)
    a = None
    for _ in range(800):
        a = w.grade("uploader", "OpenAI", 1460) or a
    assert a is not None
    assert a["severity"] == "critical"
    # EN: the band-upgrade alert carries the real accumulated total at the
    #     moment it crossed 1 MB, not a first-packet "0.0 MB" (#160)
    # FR: l'alerte de montée de bande porte le total réellement accumulé au
    #     moment du franchissement du Mo, pas « 0.0 MB » (#160)
    assert a["details"]["bytes_out"] >= 1024 * 1024
    assert a["details"]["bytes_out"] > 1460
    assert "1.0 MB" in a["message"]


def test_min_bytes_gates_generic_destinations():
    """EN: A non-AI destination only alerts once its rolling upload passes
    the mass-upload floor (issue #160): 100 packets under NONAI_MIN_B are
    silent, crossing it alerts with the accumulated total.
    FR: Une destination non-IA n'alerte qu'une fois son upload cumulé
    passé le plancher « mass upload » (#160) : 100 paquets sous
    NONAI_MIN_B restent silencieux, le dépassement alerte avec le total."""
    from detection.presence import NONAI_MIN_B
    w = _watch(3600.0)
    a = None
    # EN: 100 x 2 KB = 200 KB < 256 KB floor / FR: 200 Ko < plancher 256 Ko
    for _ in range(100):
        a = w.grade("uploader", "45.77.12.9", 2048, min_bytes=NONAI_MIN_B) or a
    assert a is None
    # EN: 200 more packets push the window past the floor → critical, the
    #     alert reports the real ~590 KB+ total / FR: 200 paquets de plus
    #     franchissent le plancher → l'alerte rapporte le vrai total
    for _ in range(200):
        a = w.grade("uploader", "45.77.12.9", 2048, min_bytes=NONAI_MIN_B) or a
    assert a is not None
    # EN: fires at the crossing packet with the real windowed total
    # FR: part au paquet du franchissement avec le total fenêtré réel
    assert NONAI_MIN_B <= a["details"]["bytes_out"] <= 300 * 2048
    assert a["details"]["dest"] == "45.77.12.9"


def test_idle_probe_is_cached():
    """EN: The OS idle probe runs at most once per IDLE_CACHE_S no matter
    the packet rate — on macOS each probe spawns `ioreg`, uncached it
    stalled the event loop on every AI-dest packet (issue #161).
    FR: La sonde d'inactivité OS tourne au plus une fois par IDLE_CACHE_S
    quel que soit le débit : sur macOS chaque sonde lance `ioreg` et,
    sans cache, figeait la boucle sur chaque paquet IA (#161)."""
    calls = []
    w = PresenceWatch("Darwin",
                      idle_probe=lambda s: calls.append(1) or 3600.0)
    for _ in range(100):
        w.grade("uploader", "OpenAI", 1460)
    assert len(calls) == 1


def test_deduped_process_never_probes():
    """EN: Once a process is deduped, its packets return before the idle
    probe even runs — a deduped flood costs a dict lookup, not a
    subprocess (issue #161). / FR: Un processus dédupliqué retourne avant
    la sonde : son déluge coûte une recherche de dict, pas un
    sous-processus (#161)."""
    calls = []
    w = PresenceWatch("Darwin",
                      idle_probe=lambda s: calls.append(1) or 3600.0)
    w.grade("uploader", "OpenAI", 1460)
    assert len(calls) == 1
    w._idle_cache = (0.0, None)            # EN: expire the cache / FR: expirer le cache
    for _ in range(50):
        assert w.grade("uploader", "OpenAI", 1460) is None
    assert len(calls) == 1                 # EN: still one probe / FR: toujours une sonde
