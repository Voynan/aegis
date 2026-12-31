"""Say what is wrong, but never the value of an option: it may be a key."""

from aegis import AegisError, ConfigurationError, UsageError

_TEXTS = {
    ("key", "missing"): "The variable is not set.",
    ("key", "unreadable"): "The key file cannot be read.",
    ("key", "encoding"): (
        "The key must be the base64 text of 32 bytes, with nothing else."
    ),
    ("key", "length"): "The key must have 32 bytes.",
    ("key", "entropy"): "The key is not random enough.",
    ("key", "duplicate"): "The same key is given twice.",
    ("key", "conflict"): "These key options cannot be repeated or combined.",
    ("key", "pair"): "Use --caller-held and --key-out together.",
    ("key", "path"): "A key path cannot be a dash.",
    ("key", "alias"): "The input or output is also a key file.",
    ("key", "custody"): (
        "This file needs another kind of key. Use --key-in for a caller-held file "
        "and a master key for the others."
    ),
    ("key", "caller_key_required"): "The key file must have exactly 32 bytes.",
    ("dst", "alias"): "The input and the output are the same file.",
    ("dst", "exists"): "The file already exists.",
    ("dst", "reserved"): (
        "A name that ends in .aegis-rotate is reserved for the journals of rotation."
    ),
    ("dst", "invalid_write"): "The output did not accept the data.",
    ("src", "invalid_read"): "The input must be a blocking stream of bytes.",
    ("path", "file_required"): "The path must name a file.",
    ("path", "missing"): "Give a path.",
    ("path", "journal"): (
        "The .aegis-rotate file beside this file is not a journal that rotation can "
        "use. Nothing was changed."
    ),
    ("context", "assignment"): "Write NAME=VALUE, or only NAME for --context-null.",
    ("context", "duplicate"): "The same name is given twice.",
    ("context", "value"): "The value does not fit the type of this option.",
    ("context", "utf8"): "The text must be valid UTF-8.",
    ("fail_fast", "recursive"): "Use --fail-fast only with --recursive.",
}


def describe(error: AegisError | OSError) -> str:
    """Return the text of one diagnostic.

    The first note names the option or the data at fault. It replaces the path
    of an I/O failure, which may be the option's value or a temporary name.
    """
    notes = getattr(error, "__notes__", ())
    where = f"{notes[0]}: " if notes else ""
    if isinstance(error, OSError):
        # A failed rename names the temporary file first.
        path = error.filename2 or error.filename
        if not where and isinstance(path, str):
            where = f"{path!a}: "
        detail = error.strerror or str(error)
        return f"{where}I/O failure" + (f", {detail}" if detail else ".")
    text = str(error)
    if isinstance(error, (ConfigurationError, UsageError)):
        text = _TEXTS.get((error.field, error.reason), text)
    return where + text
