import hashlib
import os
import re
import socket
import struct
from base64 import b64decode
from dataclasses import dataclass, field

DEFAULT_INITIATOR = "iqn.2026-12.com.github.dptsec:pyiscsiclient"
MAX_REDIRECTS = 5
# Limits on what a target can make the client buffer
MAX_TEXT = 1 << 24
MAX_BLOCK_SIZE = 1 << 20
# Flat addressing names at most this many LUNs
MAX_LUNS = 16384

# Opcodes: https://www.rfc-editor.org/rfc/rfc7143#section-11.2.1.2
OP_NOP_OUT, OP_SCSI_CMD, OP_LOGIN_REQ, OP_TEXT_REQ, OP_LOGOUT_REQ = 0x00, 0x01, 0x03, 0x04, 0x06
OP_NOP_IN, OP_SCSI_RESP, OP_LOGIN_RESP, OP_TEXT_RESP, OP_DATA_IN = 0x20, 0x21, 0x23, 0x24, 0x25
OP_LOGOUT_RESP, OP_ASYNC, OP_REJECT = 0x26, 0x32, 0x3F
IMMEDIATE = 0x40
RESERVED_TAG = 0xFFFFFFFF

# Login stages: https://www.rfc-editor.org/rfc/rfc7143#section-11.12.3
SECURITY, OPERATIONAL, FULL_FEATURE = 0, 1, 3

# CHAP_A values: https://www.iana.org/assignments/ppp-numbers
CHAP_ALGORITHMS = {5: "md5", 6: "sha1", 7: "sha256", 8: "sha3_256"}

# Login status: https://www.rfc-editor.org/rfc/rfc7143#section-11.13.5
LOGIN_REDIRECT_TEMPORARY, LOGIN_REDIRECT_PERMANENT = 0x0101, 0x0102
LOGIN_AUTHENTICATION_FAILURE, LOGIN_AUTHORIZATION_FAILURE, LOGIN_NOT_FOUND = 0x0201, 0x0202, 0x0203
LOGIN_STATUS = {
    0x0101: "target moved temporarily",
    0x0102: "target moved permanently",
    0x0200: "initiator error",
    0x0201: "authentication failure",
    0x0202: "authorization failure",
    0x0203: "target not found",
    0x0204: "target removed",
    0x0205: "unsupported version",
    0x0206: "too many connections",
    0x0207: "missing parameter",
    0x0208: "can't include in session",
    0x0209: "session type not supported",
    0x020A: "session does not exist",
    0x020B: "invalid during login",
    0x0300: "target error",
    0x0301: "service unavailable",
    0x0302: "out of resources",
}

SCSI_CHECK_CONDITION = 0x02
SENSE_UNIT_ATTENTION = 0x06


class IscsiError(Exception):
    pass


class ChapRequired(IscsiError):
    pass


class LoginError(IscsiError):
    def __init__(self, status, redirect=None):
        self.status = status
        # TargetAddress of the new portal when the target moved
        self.redirect = redirect
        super().__init__(f"Login failed: {LOGIN_STATUS.get(status, 'unknown status')} (0x{status:04x})")


class ScsiError(IscsiError):
    def __init__(self, status, sense):
        self.status = status
        self.sense = sense
        # Descriptor (0x72/0x73) or fixed (0x70/0x71) sense data
        padded = sense.ljust(14, b"\x00")
        self.sense_key, self.asc, self.ascq = (padded[1] & 0x0F, padded[2], padded[3]) if padded[0] & 0x7F in (0x72, 0x73) else (padded[2] & 0x0F, padded[12], padded[13])
        super().__init__(f"SCSI command failed: status 0x{status:02x}, sense key 0x{self.sense_key:x}, asc 0x{self.asc:02x}, ascq 0x{self.ascq:02x}")


@dataclass
class Pdu:
    header: bytes
    data: bytes

    @property
    def opcode(self):
        return self.header[0] & 0x3F

    @property
    def flags(self):
        return self.header[1]

    def uint32(self, offset):
        return struct.unpack_from(">I", self.header, offset)[0]


@dataclass
class Target:
    name: str
    # TargetAddress values, "host[:port][,portal-group-tag]"
    addresses: list = field(default_factory=list)


@dataclass
class Inquiry:
    qualifier: int
    device_type: int
    vendor: str
    product: str
    revision: str


def encode_text(keys):
    return b"".join(f"{key}={value}".encode() + b"\x00" for key, value in keys.items())


def decode_text(data):
    return [tuple(item.split("=", 1)) for item in data.decode(errors="replace").split("\x00") if "=" in item]


def decode_binary(value):
    """Hex or Base64 binary-value: https://www.rfc-editor.org/rfc/rfc7143#section-6.1"""
    return b64decode(value[2:]) if value[:2] in ("0b", "0B") else bytes.fromhex(value[2:])


def parse_address(address):
    """TargetAddress to (host, port): https://www.rfc-editor.org/rfc/rfc7143#section-13.8"""
    match = re.fullmatch(r"\[?(.+?)\]?(?::(\d+))?(?:,\d+)?", address)
    if not match:
        raise IscsiError(f"Malformed TargetAddress: {address!r}")
    return match[1], int(match[2] or 3260)


def encode_lun(lun):
    """First-level LUN including its addressing method bits, as Linux numbers LUNs"""
    return struct.pack(">H6x", lun)


class IscsiClient:
    """
    Single-connection, read-only iSCSI initiator.
    A failed login or any IscsiError other than ScsiError leaves the connection unusable; reconnect before retrying.
    """

    def __init__(self, host, port=3260, timeout=10, initiator_name=DEFAULT_INITIATOR):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.initiator_name = initiator_name
        self.sock = None
        self.params = {}

    def connect(self, sock=None, address=None):
        """Connect to the portal, to another (host, port) such as a redirect, or adopt a connected socket"""
        # Where the connection goes: the portal unless a redirect was followed
        self.address = address or (self.host, self.port)
        self.sock = sock or socket.create_connection(self.address, self.timeout)
        self.itt = 0
        self.cmdsn = 1
        self.exp_statsn = 0
        self.params = {}

    def disconnect(self):
        if self.sock:
            self.sock.close()
            self.sock = None

    def next_itt(self):
        self.itt += 1
        return self.itt

    def send_pdu(self, opcode, flags, itt, body, data=b"", lun=bytes(8)):
        """
        Send one PDU without digests.
        lun fills bytes 8-15 (ISID and TSIH for login) and body fills bytes 20-47.
        """
        header = struct.pack(">BB2xB3s8sI", opcode, flags, 0, len(data).to_bytes(3, "big"), lun, itt) + body.ljust(28, b"\x00")
        self.sock.sendall(header + data + bytes(-len(data) % 4))

    def recv_exact(self, length):
        buffer = bytearray()
        while len(buffer) < length:
            chunk = self.sock.recv(length - len(buffer))
            if not chunk:
                raise IscsiError("Connection closed by target")
            buffer += chunk
        return bytes(buffer)

    def recv_pdu(self, expected=None):
        """Return the next PDU, answering NOP-In pings and skipping asynchronous messages"""
        while True:
            header = self.recv_exact(48)
            self.recv_exact(header[4] * 4)
            length = int.from_bytes(header[5:8], "big")
            pdu = Pdu(header, self.recv_exact(length + -length % 4)[:length])
            if pdu.opcode == OP_NOP_IN and pdu.uint32(16) == RESERVED_TAG:
                if pdu.uint32(20) != RESERVED_TAG:
                    self.send_pdu(OP_NOP_OUT | IMMEDIATE, 0x80, RESERVED_TAG, struct.pack(">III", pdu.uint32(20), self.cmdsn, self.exp_statsn), lun=header[8:16])
                continue
            # Data-In carries StatSN only with the S bit
            if pdu.opcode != OP_DATA_IN or pdu.flags & 0x01:
                self.exp_statsn = (pdu.uint32(24) + 1) & 0xFFFFFFFF
            if pdu.opcode == OP_ASYNC:
                continue
            if pdu.opcode == OP_REJECT:
                raise IscsiError(f"Target rejected a PDU: reason 0x{header[2]:02x}")
            if expected is not None and pdu.opcode != expected:
                raise IscsiError(f"Unexpected PDU: opcode 0x{pdu.opcode:02x}")
            return pdu

    def login_request(self, keys, csg, nsg=None):
        """
        One Login Request/Response exchange; nsg asks to transit to that stage.
        Returns whether the target agreed to transit and the keys it sent.
        """
        flags = csg << 2 | (0x80 | nsg if nsg is not None else 0)
        data, text = b"", encode_text(keys)
        while True:
            self.send_pdu(OP_LOGIN_REQ | IMMEDIATE, flags, self.login_itt, struct.pack(">4xII", self.cmdsn, self.exp_statsn), text, self.isid + bytes(2))
            pdu = self.recv_pdu(OP_LOGIN_RESP)
            data += pdu.data
            if len(data) > MAX_TEXT:
                raise IscsiError("Login response is too large")
            status = struct.unpack_from(">H", pdu.header, 36)[0]
            if status:
                raise LoginError(status, dict(decode_text(data)).get("TargetAddress"))
            # C bit: the target's text continues in the next response
            if not pdu.flags & 0x40:
                return bool(pdu.flags & 0x80), dict(decode_text(data))
            flags, text = csg << 2, b""

    def login_stage(self, keys, csg, nsg):
        """Send keys and transit to nsg, allowing the target one extra round"""
        transit, params = self.login_request(keys, csg, nsg)
        if not transit:
            transit, more = self.login_request({}, csg, nsg)
            params.update(more)
        if not transit:
            raise IscsiError("Target did not complete login negotiation")
        return params

    def login(self, target=None, username=None, secret=None, auth_methods=None):
        """
        Log in to a target, or open a discovery session when no target is given, following login redirects.
        auth_methods is offered in order of preference and defaults to CHAP,None with a username and None without.
        Returns the authentication performed, "CHAP" or "None", and raises ChapRequired when the target wants CHAP and no username was given.
        """
        auth_methods = auth_methods or (("CHAP", "None") if username else ("None",))
        for _ in range(MAX_REDIRECTS):
            try:
                return self.negotiate(target, username, secret, auth_methods)
            except LoginError as e:
                if not e.redirect:
                    raise
                self.disconnect()
                self.connect(address=parse_address(e.redirect))
        return self.negotiate(target, username, secret, auth_methods)

    def negotiate(self, target, username, secret, auth_methods):
        """Run the login phase on the current connection"""
        # Random ISID: always a new session, never a reinstatement of an existing one
        self.isid = b"\x80" + os.urandom(5)
        self.login_itt = self.next_itt()
        keys = {"InitiatorName": self.initiator_name, "SessionType": "Normal" if target else "Discovery", "AuthMethod": ",".join(auth_methods)}
        if target:
            keys["TargetName"] = target
        # Ask to transit at once; a target that selects CHAP answers without the T bit (RFC 7143 appendix B)
        transit, self.params = self.login_request(keys, SECURITY, OPERATIONAL)
        method = self.params.get("AuthMethod", "None")
        if transit:
            # The target left the security stage at once, so it authenticates nothing whichever method it named
            method = "None"
        elif method == "CHAP":
            if not username:
                raise ChapRequired("Target requires CHAP authentication")
            # https://www.rfc-editor.org/rfc/rfc7143#section-12.1.3
            _, challenge = self.login_request({"CHAP_A": ",".join(map(str, CHAP_ALGORITHMS))}, SECURITY)
            try:
                digest = hashlib.new(CHAP_ALGORITHMS[int(challenge["CHAP_A"], 0)], bytes([int(challenge["CHAP_I"], 0)]) + (secret or "").encode() + decode_binary(challenge["CHAP_C"]))
            except (KeyError, ValueError) as e:
                raise IscsiError(f"Malformed CHAP challenge: {e!r}") from e
            self.params.update(self.login_stage({"CHAP_N": username, "CHAP_R": f"0x{digest.hexdigest()}"}, SECURITY, OPERATIONAL))
        elif method != "None":
            raise IscsiError(f"Target did not accept an offered AuthMethod: {method}")
        else:
            self.params.update(self.login_stage({}, SECURITY, OPERATIONAL))

        keys = {"HeaderDigest": "None", "DataDigest": "None", "MaxRecvDataSegmentLength": 262144}
        if target:
            # Offer the usual set so the target has nothing left to propose; nothing is ever written
            keys.update({
                "ErrorRecoveryLevel": 0,
                "InitialR2T": "Yes",
                "ImmediateData": "No",
                "MaxBurstLength": 262144,
                "MaxOutstandingR2T": 1,
                "MaxConnections": 1,
                "DataPDUInOrder": "Yes",
                "DataSequenceInOrder": "Yes",
                "DefaultTime2Wait": 2,
                "DefaultTime2Retain": 0,
            })
        self.params.update(self.login_stage(keys, OPERATIONAL, FULL_FEATURE))
        return method

    def logout(self):
        """Close the session; call disconnect() afterwards"""
        self.send_pdu(OP_LOGOUT_REQ | IMMEDIATE, 0x80, self.next_itt(), struct.pack(">4xII", self.cmdsn, self.exp_statsn))
        self.recv_pdu(OP_LOGOUT_RESP)

    def discover(self):
        """SendTargets=All: https://www.rfc-editor.org/rfc/rfc7143#appendix-C"""
        itt, ttt, lun = self.next_itt(), RESERVED_TAG, bytes(8)
        data, text = b"", encode_text({"SendTargets": "All"})
        while True:
            self.send_pdu(OP_TEXT_REQ, 0x80, itt, struct.pack(">III", ttt, self.cmdsn, self.exp_statsn), text, lun)
            self.cmdsn += 1
            pdu = self.recv_pdu(OP_TEXT_RESP)
            data += pdu.data
            if len(data) > MAX_TEXT:
                raise IscsiError("SendTargets response is too large")
            if pdu.flags & 0x80:
                break
            # Long response: continue with empty requests carrying the target's tag
            ttt, lun, text = pdu.uint32(20), pdu.header[8:16], b""
        targets = []
        for key, value in decode_text(data):
            if key == "TargetName":
                targets.append(Target(value))
            elif key == "TargetAddress" and targets:
                targets[-1].addresses.append(value)
        return targets

    def scsi_command(self, lun, cdb, length=0):
        """Run a SCSI command that reads up to length bytes and return the data received"""
        for _ in range(3):
            self.send_pdu(OP_SCSI_CMD, 0xC1 if length else 0x81, self.next_itt(), struct.pack(">III", length, self.cmdsn, self.exp_statsn) + cdb.ljust(16, b"\x00"), lun=encode_lun(lun))
            self.cmdsn += 1
            data, received = bytearray(length), 0
            while True:
                pdu = self.recv_pdu()
                if pdu.opcode == OP_SCSI_RESP:
                    if pdu.header[2]:
                        raise IscsiError(f"Target failed the SCSI command: response 0x{pdu.header[2]:02x}")
                    status, sense = pdu.header[3], pdu.data[2:2 + int.from_bytes(pdu.data[:2], "big")]
                    break
                if pdu.opcode != OP_DATA_IN:
                    raise IscsiError(f"Unexpected PDU: opcode 0x{pdu.opcode:02x}")
                end = pdu.uint32(40) + len(pdu.data)
                if end > length:
                    raise IscsiError("Target sent more data than requested")
                data[pdu.uint32(40):end] = pdu.data
                received = max(received, end)
                # S bit: status is included and no SCSI Response follows
                if pdu.flags & 0x01:
                    status, sense = pdu.header[3], b""
                    break
            if not status:
                return bytes(data[:received])
            error = ScsiError(status, sense)
            # Unit attentions (power on, LUNs changed, ...) are reported once per condition; retry
            if status != SCSI_CHECK_CONDITION or error.sense_key != SENSE_UNIT_ATTENTION:
                break
        raise error

    def report_luns(self):
        """REPORT LUNS, as the LUN numbers to pass to the other commands"""
        data = self.scsi_command(0, struct.pack(">B5xI2x", 0xA0, 4096), 4096).ljust(8, b"\x00")
        length = 8 + min(struct.unpack_from(">I", data)[0], 8 * MAX_LUNS)
        if length > len(data):
            data = self.scsi_command(0, struct.pack(">B5xI2x", 0xA0, length), length)
        return [struct.unpack_from(">H", data, offset)[0] for offset in range(8, min(length, len(data)) - 7, 8)]

    def inquiry(self, lun):
        """Standard INQUIRY"""
        data = self.scsi_command(lun, struct.pack(">B2xHx", 0x12, 96), 96).ljust(36, b"\x00")
        return Inquiry(data[0] >> 5, data[0] & 0x1F, *(data[start:end].decode(errors="replace").strip() for start, end in ((8, 16), (16, 32), (32, 36))))

    def read_capacity(self, lun):
        """Return (block count, block size), using READ CAPACITY(16) when the LUN exceeds 32-bit LBAs"""
        last_lba, block_size = struct.unpack(">II", self.scsi_command(lun, struct.pack(">B9x", 0x25), 8).ljust(8, b"\x00"))
        if last_lba == 0xFFFFFFFF:
            last_lba, block_size = struct.unpack_from(">QI", self.scsi_command(lun, struct.pack(">BB8xI2x", 0x9E, 0x10, 32), 32).ljust(12, b"\x00"))
        if not 0 < block_size <= MAX_BLOCK_SIZE:
            raise IscsiError(f"Target reported an unusable block size: {block_size}")
        return last_lba + 1, block_size

    def read(self, lun, lba, blocks, block_size=512):
        """Read blocks in one READ(10) or READ(16) command; keep each call within the target's transfer limit"""
        cdb = struct.pack(">BxIxHx", 0x28, lba, blocks) if lba + blocks <= 1 << 32 and blocks < 1 << 16 else struct.pack(">BxQI2x", 0x88, lba, blocks)
        data = self.scsi_command(lun, cdb, blocks * block_size)
        if len(data) != blocks * block_size:
            raise IscsiError(f"Short read: {len(data)} of {blocks * block_size} bytes")
        return data
