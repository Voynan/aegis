"""Failures callers can distinguish without inspecting error text."""


class AegisError(Exception):
    """Base class for failures diagnosed by Aegis."""

    _message = "Aegis operation failed"

    def __init__(self, *, reason: str) -> None:
        self.reason = reason
        super().__init__(self._message)

    def __reduce__(self) -> tuple[object, tuple[object, ...], dict[str, object]]:
        # A worker returns exceptions by value. Replaying args through __init__
        # would pass the rendered text to a keyword-only constructor.
        return Exception.__new__, (type(self), *self.args), vars(self)


class ConfigurationError(AegisError):
    """A key source could not be configured."""

    _message = "Check the external key source configuration."

    def __init__(self, *, field: str, reason: str) -> None:
        if field == "key" and reason != "protocol":
            self._message = (
                "Check the local key. For a first key, use os.urandom(32), with "
                "base64.b64encode for files or environment variables. "
                "A new key cannot open existing files."
            )
        self.field = field
        super().__init__(reason=reason)


class FormatError(AegisError):
    """The input cannot be interpreted as a supported Aegis header."""

    _message = "Cannot parse the Aegis header"


class NotAnAegisFile(FormatError):  # noqa: N818 - public name in architecture § 9
    """The input is empty or the magic does not match."""

    _message = "Input is empty or lacks the Aegis signature"


class UnsupportedVersion(FormatError):  # noqa: N818 - public name in architecture § 9
    """The file requests an unknown version or suite."""

    _message = "Unsupported file version or suite, upgrade aegis"

    def __init__(self, *, version: int, suite: int | None = None) -> None:
        self.version = version
        self.suite = suite
        if version < 2:
            self._message = "Unsupported file version. No Aegis release wrote it."
        super().__init__(reason="version" if suite is None else "suite")


class MalformedHeader(FormatError):  # noqa: N818 - public name in architecture § 9
    """The header is incomplete or internally inconsistent."""

    _message = "Incomplete or inconsistent Aegis header"

    def __init__(self, *, field: str, reason: str) -> None:
        self.field = field
        super().__init__(reason=reason)


class UnknownKek(AegisError):  # noqa: N818 - public name in architecture § 9
    """No configured key or source matches this file."""

    def __init__(
        self,
        *,
        file_key_id: bytes,
        available_key_ids: tuple[bytes, ...],
        file_custody: int | None = None,
    ) -> None:
        self.file_key_id = file_key_id
        self.available_key_ids = available_key_ids
        self.file_custody = file_custody
        self._message = f"No configured key for file key ID {file_key_id.hex()}"
        super().__init__(reason="unknown_kek")


class UnsealFailed(AegisError):  # noqa: N818 - public name in architecture § 9
    """The encrypted data is damaged, was changed, or cannot be opened as given."""

    _message = (
        "Body authentication failed. The encrypted data is damaged or was changed."
    )

    def __init__(self) -> None:
        super().__init__(reason="authentication")


class KeyMismatch(UnsealFailed):
    """The wrap failed authentication or the commitment did not match."""

    _message = "The key or custody record does not match this file"

    def __init__(self, *, reason: str) -> None:
        if reason not in ("unwrap", "commitment"):
            raise ValueError("Invalid key mismatch reason")
        AegisError.__init__(self, reason=reason)


class ContextMismatch(UnsealFailed):
    """The key is right, but the file belongs to another context."""

    _message = (
        "The context does not match this file. In a caller-held file, "
        "a damaged header gives the same error."
    )

    def __init__(self) -> None:
        AegisError.__init__(self, reason="context")


class TruncatedFile(UnsealFailed):
    """The reader can prove the body ends early."""

    _message = "The file ends before its final chunk is complete"

    def __init__(self) -> None:
        AegisError.__init__(self, reason="truncated")


class UsageError(AegisError):
    """An argument violates the contract of the operation."""

    _message = "Invalid argument"

    def __init__(
        self,
        *,
        field: str,
        reason: str,
        type_name: str | None = None,
        hint: str | None = None,
    ) -> None:
        self.field = field
        self.type_name = type_name
        self.hint = hint
        if reason == "type" and type_name:
            self._message = f"Unsupported type {type_name}"
            if hint:
                self._message += f". Convert explicitly with {hint}."
        elif reason == "range":
            self._message = "Context integers must fit in 64 signed bits"
        elif reason == "length":
            self._message = "Encoded context field exceeds the 32-bit length limit"
        elif reason == "utf8":
            self._message = "Context text must be valid UTF-8"
        elif reason == "invalid_wrap":
            self._message = "The key source returned an unusable key ID or wrapped key"
        super().__init__(reason=reason)
