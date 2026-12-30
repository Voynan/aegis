"""Pure v2 header parsing and serialization. All offsets are byte offsets."""

from dataclasses import dataclass

from .errors import MalformedHeader, NotAnAegisFile, UnsupportedVersion

MAGIC = b"AEG\x00"
VERSION = 2
SUITE = 1

MAGIC_OFFSET = 0
VERSION_OFFSET = 4
SUITE_OFFSET = 5
CUSTODY_OFFSET = 6
SALT_OFFSET = 7
COMMITMENT_OFFSET = 39
CONTEXT_TAG_OFFSET = 71
CUSTODY_LEN_OFFSET = 103
CORE_LEN = 105
RECORD_OFFSET = CORE_LEN

# Relative to the start of the mutable record.
KEY_ID_OFFSET = 0
PAYLOAD_LEN_OFFSET = 16
PAYLOAD_OFFSET = 18
LOCAL_PAYLOAD_LEN = 48
LOCAL_CUSTODY_LEN = PAYLOAD_OFFSET + LOCAL_PAYLOAD_LEN
MAX_CUSTODY_LEN = 4096

L_HDR = b"aegis-hdr-v2\x00"
L_CTX = b"aegis-ctx-v2\x00"
L_CUSTODY = b"aegis-custody-v2\x00"
L_KEK_ID = b"aegis-kek-id\x00"

INFO_BODY_KEY = b"aegis-body-key-v2"
INFO_NONCE_PREFIX = b"aegis-nonce-prefix-v2"
INFO_COMMITMENT = b"aegis-commitment-v2"
INFO_CONTEXT = b"aegis-context-v2"
INFO_DEK_WRAP = b"aegis-dek-wrap-v2"


def check_magic(data: bytes) -> None:
    """Distinguish a truncated magic at EOF from a different file type."""
    if not data:
        raise NotAnAegisFile(reason="empty")
    if not MAGIC.startswith(data[:VERSION_OFFSET]):
        raise NotAnAegisFile(reason="magic")
    if len(data) < VERSION_OFFSET:
        raise MalformedHeader(field="magic", reason="short")


def check_version(data: bytes) -> None:
    """Check through the version before requesting a suite byte."""
    check_magic(data)
    if len(data) <= VERSION_OFFSET:
        raise MalformedHeader(field="version", reason="short")
    if data[VERSION_OFFSET] != VERSION:
        raise UnsupportedVersion(version=data[VERSION_OFFSET])


def check_suite(data: bytes) -> None:
    """Check through the suite before assuming the v2 core layout."""
    check_version(data)
    if len(data) <= SUITE_OFFSET:
        raise MalformedHeader(field="suite", reason="short")
    if data[SUITE_OFFSET] != SUITE:
        raise UnsupportedVersion(version=VERSION, suite=data[SUITE_OFFSET])


def _check_size(actual: int, expected: int, field: str) -> None:
    if actual != expected:
        reason = "short" if actual < expected else "excess"
        raise MalformedHeader(field=field, reason=reason)


@dataclass(frozen=True)
class Core:
    """Immutable v2 fields covered by the chunk associated data."""

    custody: int
    salt: bytes
    commitment: bytes
    context_tag: bytes
    custody_len: int

    def _validate(self) -> None:
        if self.custody == 0:
            valid = self.custody_len == 0
        elif self.custody == 1:
            valid = self.custody_len == LOCAL_CUSTODY_LEN
        elif self.custody == 2:
            valid = PAYLOAD_OFFSET < self.custody_len <= MAX_CUSTODY_LEN
        else:
            raise MalformedHeader(field="custody", reason="invalid")
        if not valid:
            raise MalformedHeader(field="custody_len", reason="invalid")
        if len(self.salt) != 32:
            raise MalformedHeader(field="salt", reason="invalid")
        if len(self.commitment) != 32:
            raise MalformedHeader(field="commitment", reason="invalid")
        if len(self.context_tag) != 32:
            raise MalformedHeader(field="context_tag", reason="invalid")

    def to_bytes(self) -> bytes:
        """Serialize the core, raising MalformedHeader for invalid fields."""
        self._validate()
        return (
            MAGIC
            + bytes((VERSION, SUITE, self.custody))
            + self.salt
            + self.commitment
            + self.context_tag
            + self.custody_len.to_bytes(2, "big")
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Core":
        """Validate the prefix and length declaration before reading any record."""
        check_suite(data)
        _check_size(len(data), CORE_LEN, "core")
        core = cls(
            data[CUSTODY_OFFSET],
            data[SALT_OFFSET:COMMITMENT_OFFSET],
            data[COMMITMENT_OFFSET:CONTEXT_TAG_OFFSET],
            data[CONTEXT_TAG_OFFSET:CUSTODY_LEN_OFFSET],
            int.from_bytes(data[CUSTODY_LEN_OFFSET:CORE_LEN], "big"),
        )
        core._validate()
        return core


@dataclass(frozen=True)
class CustodyRecord:
    """Identifier and unpadded wrap. The core determines available capacity."""

    key_id: bytes
    payload: bytes


def _check_payload_len(core: Core, size: int) -> None:
    if core.custody == 1 and size != LOCAL_PAYLOAD_LEN:
        raise MalformedHeader(field="payload_len", reason="invalid")
    if not 1 <= size <= core.custody_len - PAYLOAD_OFFSET:
        raise MalformedHeader(field="payload_len", reason="invalid")


def _check_key_id(key_id: bytes) -> None:
    if len(key_id) != PAYLOAD_LEN_OFFSET or not any(key_id):
        raise MalformedHeader(field="key_id", reason="invalid")


@dataclass(frozen=True)
class Header:
    """A v2 core with its optional custody record."""

    core: Core
    record: CustodyRecord | None

    def to_bytes(self) -> bytes:
        """Encode the header including only the padding required by the core."""
        core = self.core.to_bytes()
        if (self.record is None) != (self.core.custody_len == 0):
            raise MalformedHeader(field="record", reason="invalid")
        if self.record is None:
            return core
        size = len(self.record.payload)
        _check_payload_len(self.core, size)
        _check_key_id(self.record.key_id)
        padding = self.core.custody_len - PAYLOAD_OFFSET - size
        return (
            core
            + self.record.key_id
            + size.to_bytes(2, "big")
            + self.record.payload
            + bytes(padding)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> "Header":
        """Parse exactly one header. Body bytes are an error under ADR-0042."""
        core = Core.from_bytes(data[:CORE_LEN])
        _check_size(len(data), CORE_LEN + core.custody_len, "header")
        if not core.custody_len:
            return cls(core, None)
        raw = data[RECORD_OFFSET:]
        size = int.from_bytes(raw[PAYLOAD_LEN_OFFSET:PAYLOAD_OFFSET], "big")
        _check_payload_len(core, size)
        if any(raw[PAYLOAD_OFFSET + size :]):
            raise MalformedHeader(field="padding", reason="invalid")
        key_id = raw[KEY_ID_OFFSET:PAYLOAD_LEN_OFFSET]
        _check_key_id(key_id)
        payload = raw[PAYLOAD_OFFSET : PAYLOAD_OFFSET + size]
        return cls(core, CustodyRecord(key_id, payload))
