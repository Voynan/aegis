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
    ("dst", "invalid_write"): "The output did not accept the data.",
    ("src", "invalid_read"): "The input did not return binary data.",
    ("path", "file_required"): "The path must name a file.",
    ("path", "missing"): "Give a path.",
    ("path", "journal"): (
        "The .aegis-rotate journal beside the file cannot be used. Nothing was changed."
    ),
    ("context", "assignment"): "Write NAME=VALUE, or only NAME for --context-null.",
    ("context", "duplicate"): "The same name is given twice.",
    ("context", "value"): "The value does not fit the type of this option.",
    ("fail_fast", "recursive"): "Use --fail-fast only with --recursive.",
}


def describe(error: AegisError | OSError) -> str:
    """Return the text of one diagnostic.

    A note names the option at fault. It then replaces the path of an I/O
    failure, because that path is the option's value.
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
