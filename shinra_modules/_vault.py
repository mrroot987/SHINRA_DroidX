"""Protected built-in key vault (never exposed in GUI, logs, or settings responses)."""
from __future__ import annotations

import base64
import json
import zlib

_BLOB = (
    "E0SEo>r5_nUXLG5_G5P#+TjhaLQAAqXaE_}(RcwyWeWO*oX};-<T-nwYw|F8d&_8|"
    "LeR>JIfE_gaEHjst4py6r0hqd0mLsv+MT|GfW-#Ki2KqD^##i>Ube+jX-ti~--&yq"
    "r+4OPz)N4|67mZ$sxKCK?rd2+f!G#IN+E!zM0A!>kXaki"
)
_MASK = b"SHINRA-DROIDX-VAULT-V1"


def get_builtin_keys() -> list[str]:
    """Decode built-in multi-key pool for internal VirusTotal execution only."""
    try:
        dec = base64.b85decode(_BLOB.encode("ascii"))
        raw = bytes(b ^ _MASK[i % len(_MASK)] for i, b in enumerate(dec))
        items = json.loads(zlib.decompress(raw).decode("utf-8"))
        return [str(k).strip() for k in items if str(k).strip()]
    except Exception:
        return []
