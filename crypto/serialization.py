import base64
import binascii
import os
import tempfile

from pathlib import Path


def to_base64(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise TypeError("Input must be bytes.")

    return base64.b64encode(data).decode("ascii")


def from_base64(encoded: str) -> bytes:
    if not isinstance(encoded, str):
        raise TypeError("Input must be a Base64 string.")

    try:
        return base64.b64decode(
            encoded.encode("ascii"),
            validate=True
        )
    except (ValueError, UnicodeEncodeError, binascii.Error) as exc:
        raise ValueError("Invalid Base64 data.") from exc


def write_bytes(path, data: bytes, private=False):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)

    fd, temporary_path = tempfile.mkstemp(
        dir=str(path.parent),
        prefix=path.name + ".",
        suffix=".tmp"
    )

    try:
        with os.fdopen(fd, "wb") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())

        if private:
            try:
                os.chmod(temporary_path, 0o600)
            except OSError:
                pass

        os.replace(temporary_path, path)

    except Exception:
        if os.path.exists(temporary_path):
            os.remove(temporary_path)
        raise


def read_bytes(path) -> bytes:
    path = Path(path)

    if not path.is_file():
        raise FileNotFoundError(path)

    return path.read_bytes()


def save_base64_json(path, data: bytes):
    import json

    path = Path(path)
    payload = {
        "encoding": "base64",
        "data": to_base64(data)
    }

    path.parent.mkdir(parents=True, exist_ok=True)

    path.write_text(
        json.dumps(payload, indent=4),
        encoding="utf-8"
    )


def load_base64_json(path) -> bytes:
    import json

    payload = json.loads(
        Path(path).read_text(encoding="utf-8")
    )

    if payload.get("encoding") != "base64":
        raise ValueError("Unsupported encoding.")

    return from_base64(payload["data"])
