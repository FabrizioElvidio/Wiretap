"""Linux Ask regression tests / Tests de régression du mode interactif Linux."""

import struct

from detection import nfqueue as nf


def test_linux_queue_configuration_wire_headers():
    # EN: Check Linux UAPI values independently of our encoder constants.
    # FR: Vérifier les valeurs de l'ABI Linux indépendamment de l'encodeur.
    for msg in (nf.build_config_cmd(1, 0, 7, 42), nf.build_config_params(7, 42)):
        length, msg_type, flags, seq, _ = struct.unpack_from("IHHII", msg)
        assert length == len(msg)
        assert (msg_type, flags, seq) == (0x302, 0x05, 42)
        assert msg[18:20] == b"\x00\x07"
    verdict = nf.build_verdict(123, nf.NF_ACCEPT, 7)
    assert struct.unpack_from("HH", verdict, 4) == (0x301, 1)


def test_config_waits_for_matching_ack():
    from unittest.mock import Mock
    sock = nf.NfqSocket(7)
    sock._fd = Mock()
    sock._fd.recv.side_effect = [
        struct.pack("IHHIIi", 20, 2, 0, seq, 0, 0) for seq in (11, 12)]
    sock._send_checked(nf.build_config_params(7, 12), 2)
    assert sock._fd.recv.call_count == 2


def test_matching_kernel_error_is_not_silently_accepted():
    import errno
    from unittest.mock import Mock

    import pytest

    sock = nf.NfqSocket(7)
    sock._fd = Mock()
    sock._fd.recv.return_value = (
        struct.pack("IHHIIi", 20, 2, 0, 11, 0, 0)
        + struct.pack("IHHIIi", 20, 2, 0, 12, 0, -errno.EBUSY)
    )
    with pytest.raises(OSError) as exc:
        sock._send_checked(nf.build_config_params(7, 12), 2)
    assert exc.value.errno == errno.EBUSY


def test_unrelated_ack_does_not_extend_deadline(monkeypatch):
    from unittest.mock import Mock

    import pytest

    sock = nf.NfqSocket(7)
    sock._fd = Mock()
    sock._fd.recv.return_value = struct.pack("IHHIIi", 20, 2, 0, 11, 0, 0)
    monkeypatch.setattr(nf, "time", Mock(monotonic=Mock(side_effect=[0, 1, 3])))
    with pytest.raises(OSError, match="timed out"):
        sock._send_checked(nf.build_config_params(7, 12), 2)
    assert sock._fd.recv.call_count == 1
