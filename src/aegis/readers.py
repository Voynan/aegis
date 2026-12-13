"""Binary pull readers and their seal receipt."""

from dataclasses import dataclass


@dataclass(frozen=True, repr=False)
class Receipt:
    """Result of a completed seal, including the DEK only in caller custody."""

    size: int
    algorithm: str
    version: int
    key: bytes | None
    key_id: bytes | None

    def __repr__(self) -> str:
        key = "<redacted 32 bytes>" if self.key is not None else "None"
        return f"Receipt(size={self.size}, version={self.version}, key={key})"
