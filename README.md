# pyiscsiclient

Pure-Python iSCSI initiator ([RFC 7143](https://www.rfc-editor.org/rfc/rfc7143)) with no dependencies outside the standard library.

It is a single-connection, read-only client: it discovers targets, authenticates with CHAP, enumerates LUNs and reads blocks. It never issues a write.

## Install

```
pip install git+https://github.com/dptsec/pyiscsiclient
```

## Usage

```python
from pyiscsiclient import IscsiClient, LoginError

client = IscsiClient("192.0.2.10", initiator_name="iqn.2026-12.com.example:host")

# Discovery session
client.connect()
client.login()
targets = client.discover()
client.logout()
client.disconnect()

# Normal session
client.connect()
try:
    method = client.login(targets[0].name, "user", "secret")
except LoginError as e:
    ...  # e.status
for lun in client.report_luns():
    print(lun, client.inquiry(lun), client.read_capacity(lun))
first_sector = client.read(0, 0, 1)
client.logout()
client.disconnect()
```

`login()` returns the authentication that was performed, `"CHAP"` or `"None"`. It offers `CHAP,None` when a username is given and `None` otherwise; pass `auth_methods` to offer a different list or order of preference.

Login redirects ("target moved") are followed, up to 5 in a row, by reconnecting to the `TargetAddress` the target returns.

A failed login, or any `IscsiError` other than `ScsiError`, leaves the connection unusable; call `disconnect()` and `connect()` before retrying.

Each login opens a new session with a random ISID.

## Not implemented

Writes, header and data digests, mutual CHAP, multiple connections per session and error recovery levels above 0.

## Tests

```
python -m unittest discover -s tests
```

The tests run against an in-process fake target.
