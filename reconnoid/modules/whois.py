"""WHOIS lookup - non-fatal, best-effort."""
from __future__ import annotations

import logging
from datetime import datetime
from typing import Any, Dict

try:
    import whois as pywhois
    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False


def run(domain: str, logger: logging.Logger) -> Dict[str, Any]:
    if not HAS_WHOIS:
        logger.warning("python-whois not installed - skipping WHOIS lookup")
        return {"available": False}

    logger.info(f"Fetching WHOIS for {domain}")
    try:
        w = pywhois.whois(domain)
        data: Dict[str, Any] = {"available": True}
        for key, val in dict(w).items():
            if isinstance(val, datetime):
                data[key] = val.isoformat()
            elif isinstance(val, list):
                data[key] = [v.isoformat() if isinstance(v, datetime) else str(v) for v in val]
            else:
                data[key] = str(val) if val is not None else None
        return data
    except Exception as e:
        logger.warning(f"WHOIS lookup failed: {e}")
        return {"available": False, "error": str(e)}
