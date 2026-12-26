import hashlib
import socket
import struct
import threading
import unittest
from unittest import mock

from pyiscsiclient import LOGIN_AUTHENTICATION_FAILURE, LOGIN_REDIRECT_TEMPORARY, ChapRequired, IscsiClient, IscsiError, LoginError, ScsiError
from pyiscsiclient.client import MAX_REDIRECTS, decode_text, encode_text

TARGET = "iqn.2026-12.test:disk"
BLOCKS, BLOCK_SIZE = 1 << 33, 512
CHALLENGE = bytes(range(16))
PING_TAG = 0x55


def block(lba):
    return struct.pack(">Q", lba) * (BLOCK_SIZE // 8)


class FakeTarget(threading.Thread):
    """Minimal in-process target, written from RFC 7143, that also checks the initiator's sequence numbers"""

    def __init__(self, sock, chap=None, redirect=None, lax=False, challenge=None, block_size=BLOCK_SIZE):
        super().__init__(daemon=True)
        self.sock = sock
        self.chap = chap
        # Name the initiator's first AuthMethod without enforcing it, as LIO does with authentication off
        self.lax = lax
        self.challenge = challenge or f"0x{CHALLENGE.hex()}"
        self.block_size = block_size
        self.redirect = redirect
        # Start near the wrap to exercise it
        self.statsn = 0xFFFFFFFE
        self.exp_cmdsn = None
        self.unit_attention = True
        self.nop_replies = 0
        self.errors = []

    def recv_exact(self, length):
        buffer = b""
        while len(buffer) < length:
            chunk = self.sock.recv(length - len(buffer))
            if not chunk:
                raise EOFError
            buffer += chunk
        return buffer

    def send(self, opcode, flags, itt, tail=b"", data=b"", spec=b"\x00\x00", lun=bytes(8), tag=0xFFFFFFFF, status=True):
        """tag fills bytes 20-23 and tail bytes 36-47; status advances StatSN"""
        header = struct.pack(">BB2sB3s8sIIIII12s", opcode, flags, spec, 0, len(data).to_bytes(3, "big"), lun, itt, tag, self.statsn, self.exp_cmdsn, self.exp_cmdsn + 8, tail)
        self.sock.sendall(header + data + bytes(-len(data) % 4))
        if status:
            self.statsn = (self.statsn + 1) & 0xFFFFFFFF

    def run(self):
        try:
            while self.handle():
                pass
        except EOFError:
            pass
        self.sock.close()

    def handle(self):
        header = self.recv_exact(48)
        length = int.from_bytes(header[5:8], "big")
        data = self.recv_exact(length + -length % 4)[:length]
        opcode, immediate, flags = header[0] & 0x3F, header[0] & 0x40, header[1]
        itt, tag, cmdsn, exp_statsn = struct.unpack_from(">IIII", header, 16)
        if self.exp_cmdsn is None:
            self.exp_cmdsn = cmdsn
        # A NOP-Out reply is read after later status was sent, so its ExpStatSN is stale by then
        elif exp_statsn != self.statsn and opcode != 0x00:
            self.errors.append(f"opcode 0x{opcode:02x}: ExpStatSN {exp_statsn}, expected {self.statsn}")
        if cmdsn != self.exp_cmdsn:
            self.errors.append(f"opcode 0x{opcode:02x}: CmdSN {cmdsn}, expected {self.exp_cmdsn}")
        if not immediate:
            self.exp_cmdsn += 1
        if opcode == 0x03:
            return self.login(header, flags, itt, dict(decode_text(data)))
        if opcode == 0x04 and tag == 0xFFFFFFFF:
            # Split the answer over two responses to exercise continuation
            self.send(0x24, 0, itt, data=encode_text({"TargetName": TARGET, "TargetAddress": "192.0.2.1:3260,1"}), tag=0x1234)
        elif opcode == 0x04:
            self.send(0x24, 0x80, itt, data=b"TargetAddress=[2001:db8::1]:3260,2\x00TargetName=iqn.2026-12.test:tape\x00")
        elif opcode == 0x01:
            self.scsi(header, itt)
        elif opcode == 0x00:
            self.nop_replies += tag == PING_TAG
        elif opcode == 0x06:
            self.send(0x26, 0x80, itt)
            return False
        return True

    def login(self, header, flags, itt, keys):
        transit, csg, reply, status = flags & 0x80, flags >> 2 & 3, {}, 0
        if self.redirect:
            reply, status = {"TargetAddress": self.redirect}, 0x0101
        elif "AuthMethod" in keys:
            allowed, offered = "CHAP" if self.chap else "None", keys["AuthMethod"].split(",")
            reply["AuthMethod"] = offered[0] if self.lax else allowed if allowed in offered else "Reject"
            transit = transit and not self.chap
        elif "CHAP_A" in keys:
            reply = {"CHAP_A": 5, "CHAP_I": 7, "CHAP_C": self.challenge}
        elif "CHAP_R" in keys:
            expected = hashlib.md5(b"\x07" + self.chap[1].encode() + CHALLENGE).hexdigest()
            if (keys["CHAP_N"], keys["CHAP_R"]) != (self.chap[0], f"0x{expected}"):
                status = 0x0201
        elif csg == 1:
            reply = {"HeaderDigest": keys["HeaderDigest"], "DataDigest": keys["DataDigest"], "MaxRecvDataSegmentLength": 8192}
        flags = csg << 2 | (0x80 | flags & 3 if transit and not status else 0)
        self.send(0x23, flags, itt, struct.pack(">H", status), encode_text(reply), lun=header[8:14] + b"\x00\x01")
        return not status

    def check_condition(self, itt, sense):
        self.send(0x21, 0x80, itt, data=struct.pack(">H", len(sense)) + sense, spec=b"\x00\x02")

    def scsi(self, header, itt):
        lun, cdb, length = header[9], header[32:48], struct.unpack_from(">I", header, 20)[0]
        if self.unit_attention:
            self.unit_attention = False
            # Fixed sense: unit attention, power on
            self.check_condition(itt, bytes([0x70, 0, 6, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0x29, 0]))
            return
        if lun > 1:
            # Descriptor sense: illegal request, logical unit not supported
            self.check_condition(itt, bytes([0x72, 5, 0x25, 0, 0, 0, 0, 0]))
            return
        if cdb[0] == 0xA0:
            data = struct.pack(">I4x", 16) + struct.pack(">H6x", 0) + struct.pack(">H6x", 1)
        elif cdb[0] == 0x12:
            data = bytes([0, 0, 5, 2, 31, 0, 0, 0]) + b"FAKE    " + b"Virtual Disk    " + b"1.0 "
        elif cdb[0] == 0x25:
            data = struct.pack(">II", 0xFFFFFFFF, BLOCK_SIZE)
        elif cdb[0] == 0x9E:
            data = struct.pack(">QI20x", BLOCKS - 1, self.block_size)
        else:
            lba, count = struct.unpack_from(">IxH", cdb, 2) if cdb[0] == 0x28 else struct.unpack_from(">QI", cdb, 2)
            data = b"".join(block(lba + index) for index in range(count))
        data, half = data[:length], len(data[:length]) // 2
        # Ping the initiator mid-command, then send the data as two Data-In PDUs
        self.send(0x20, 0x80, 0xFFFFFFFF, lun=header[8:16], tag=PING_TAG, status=False)
        self.send(0x25, 0, itt, struct.pack(">III", 0, 0, 0), data[:half], status=False)
        if cdb[0] in (0x28, 0x88):
            # Status rides on the last Data-In and no SCSI Response follows
            self.send(0x25, 0x81, itt, struct.pack(">III", 1, half, 0), data[half:])
        else:
            self.send(0x25, 0x80, itt, struct.pack(">III", 1, half, 0), data[half:], status=False)
            self.send(0x21, 0x82 if len(data) < length else 0x80, itt, struct.pack(">III", 2, 0, length - len(data)))


class ClientTest(unittest.TestCase):
    def serve(self, **options):
        """Start a fake target and return the initiator's end of its connection"""
        ours, theirs = socket.socketpair()
        ours.settimeout(5)
        self.target = FakeTarget(theirs, **options)
        self.target.start()
        self.addCleanup(self.finish, self.target)
        return ours

    def session(self, **options):
        self.client = IscsiClient("fake")
        self.client.connect(self.serve(**options))
        return self.client

    def finish(self, target):
        self.client.disconnect()
        target.join(5)
        self.assertEqual(target.errors, [])

    def test_discovery(self):
        client = self.session()
        self.assertEqual(client.login(), "None")
        targets = client.discover()
        self.assertEqual([(target.name, target.addresses) for target in targets], [(TARGET, ["192.0.2.1:3260,1", "[2001:db8::1]:3260,2"]), ("iqn.2026-12.test:tape", [])])
        client.logout()

    def test_chap(self):
        client = self.session(chap=("user", "secret"))
        self.assertEqual(client.login(TARGET, "user", "secret"), "CHAP")
        self.assertEqual(client.params["MaxRecvDataSegmentLength"], "8192")
        client.logout()

    def test_chap_wrong_secret(self):
        client = self.session(chap=("user", "secret"))
        with self.assertRaises(LoginError) as raised:
            client.login(TARGET, "user", "wrong")
        self.assertEqual(raised.exception.status, LOGIN_AUTHENTICATION_FAILURE)

    def test_chap_required(self):
        client = self.session(chap=("user", "secret"))
        with self.assertRaises(ChapRequired):
            client.login(TARGET, auth_methods=("None", "CHAP"))

    def test_chap_not_offered(self):
        client = self.session(chap=("user", "secret"))
        with self.assertRaises(IscsiError):
            client.login(TARGET)

    def test_optional_auth(self):
        client = self.session()
        self.assertEqual(client.login(TARGET, "user", "secret"), "None")
        client.logout()

    def test_named_method_not_enforced(self):
        client = self.session(lax=True)
        self.assertEqual(client.login(TARGET, "user", "secret"), "None")
        client.logout()

    def test_malformed_challenge(self):
        client = self.session(chap=("user", "secret"), challenge="0xzz")
        with self.assertRaisesRegex(IscsiError, "Malformed CHAP challenge"):
            client.login(TARGET, "user", "secret")

    def test_unusable_block_size(self):
        for block_size in (0, 0xFFFFFFFF):
            client = self.session(block_size=block_size)
            client.login(TARGET)
            with self.assertRaisesRegex(IscsiError, "unusable block size"):
                client.read_capacity(0)
            client.disconnect()

    def test_short_read(self):
        client = self.session()
        client.login(TARGET)
        with self.assertRaisesRegex(IscsiError, "Short read"):
            client.read(0, 0, 2, 2 * BLOCK_SIZE)

    def test_redirect(self):
        client = self.session(redirect="[2001:db8::9]:3261,2")
        with mock.patch("socket.create_connection", side_effect=lambda address, timeout: self.serve()) as connect:
            self.assertEqual(client.login(TARGET), "None")
        connect.assert_called_once_with(("2001:db8::9", 3261), client.timeout)
        self.assertEqual(client.report_luns(), [0, 1])
        client.logout()

    def test_redirect_loop(self):
        client = self.session(redirect="192.0.2.9")
        with mock.patch("socket.create_connection", side_effect=lambda address, timeout: self.serve(redirect="192.0.2.9")) as connect, self.assertRaises(LoginError) as raised:
            client.login(TARGET)
        self.assertEqual((raised.exception.status, connect.call_count), (LOGIN_REDIRECT_TEMPORARY, MAX_REDIRECTS))
        connect.assert_called_with(("192.0.2.9", 3260), client.timeout)

    def test_scsi(self):
        client = self.session()
        client.login(TARGET)
        self.assertEqual(client.report_luns(), [0, 1])
        inquiry = client.inquiry(1)
        self.assertEqual((inquiry.qualifier, inquiry.device_type, inquiry.vendor, inquiry.product, inquiry.revision), (0, 0, "FAKE", "Virtual Disk", "1.0"))
        self.assertEqual(client.read_capacity(0), (BLOCKS, BLOCK_SIZE))
        self.assertEqual(client.read(0, 7, 3), block(7) + block(8) + block(9))
        self.assertEqual(client.read(0, (1 << 32) + 5, 2), block((1 << 32) + 5) + block((1 << 32) + 6))
        with self.assertRaises(ScsiError) as raised:
            client.inquiry(2)
        self.assertEqual((raised.exception.sense_key, raised.exception.asc), (5, 0x25))
        client.logout()
        # One ping per command that returned data
        self.assertEqual(self.target.nop_replies, 6)


if __name__ == "__main__":
    unittest.main()
