"""Rotate custody while preserving the v1 core and ciphertext."""

from collections.abc import Callable
from dataclasses import dataclass
from typing import BinaryIO, Literal

from . import envelope
from . import format as fmt
from .errors import UsageError
from .keys import CallerHeld, KeySource, _LocalKeys

Outcome = Literal["rotated", "already_current", "skipped_caller_held"]


def _encode_header(header: fmt.Header) -> bytes:
    # The journal cannot restore body bytes overwritten by an oversized record.
    data = header.to_bytes()
    if len(data) != fmt.CORE_LEN + header.core.custody_len:
        raise UsageError(field="payload", reason="invalid_wrap")
    return data


@dataclass(frozen=True, repr=False)
class _Rotation:
    """Per-call custody and binary stream operations supplied by the vault."""

    source: _LocalKeys | CallerHeld | KeySource
    recover: Callable[[fmt.Header, bytes | None], bytes]
    wrap: Callable[[fmt.Core, bytes], fmt.CustodyRecord]
    read: Callable[[BinaryIO, int], bytes]
    write: Callable[[BinaryIO, bytes], None]

    def verify(self, header: fmt.Header) -> bytes:
        """Check the recovered key against the original core."""
        dek = self.recover(header, None)
        keys = envelope.schedule(dek, header.core.salt)
        envelope.check_commitment(keys.commitment, header.core.commitment)
        if (
            not isinstance(self.source, (_LocalKeys, CallerHeld))
            and self.source.capacity != header.core.custody_len - fmt.PAYLOAD_OFFSET
        ):
            raise UsageError(field="key", reason="capacity")
        return dek

    def replacement(self, header: fmt.Header, dek: bytes) -> tuple[Outcome, fmt.Header]:
        """Rewrap the verified data key only if the primary changed."""
        if header.record is None or isinstance(self.source, CallerHeld):
            raise UsageError(field="key", reason="custody")
        primary = (
            envelope.kek_id(self.source._primary)
            if isinstance(self.source, _LocalKeys)
            else self.source.key_id
        )
        if header.record.key_id == primary:
            return "already_current", header
        return "rotated", fmt.Header(header.core, self.wrap(header.core, dek))

    def prepare(self, header: fmt.Header) -> tuple[Outcome, fmt.Header]:
        """Verify wrapped custody or pass a caller-held header through."""
        if header.record is None:
            return "skipped_caller_held", header
        return self.replacement(header, self.verify(header))

    def rewrap(self, header: fmt.Header, src: BinaryIO, dst: BinaryIO) -> Outcome:
        """Write the selected header and copy every remaining input byte."""
        outcome, selected = self.prepare(header)
        self.write(dst, _encode_header(selected))
        while block := self.read(src, 65_536):
            self.write(dst, block)
            if len(block) < 65_536:  # read_exactly has already seen EOF.
                break
            del block
        return outcome
