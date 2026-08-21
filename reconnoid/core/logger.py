"""Structured logging for Reconnoid.

One logger, configured once from CLI flags (--verbose / --quiet /
--debug), used by every module instead of ad-hoc print() calls.
"""
from __future__ import annotations

import logging

LOG_FORMAT = "[%(asctime)s] %(levelname)-7s %(name)s: %(message)s"
DATE_FORMAT = "%H:%M:%S"


def setup_logging(verbose: bool = True, quiet: bool = False, debug: bool = False) -> logging.Logger:
    logger = logging.getLogger("reconnoid")
    logger.handlers.clear()

    if debug:
        level = logging.DEBUG
    elif quiet:
        level = logging.WARNING
    elif verbose:
        level = logging.INFO
    else:
        level = logging.WARNING

    handler = logging.StreamHandler()
    handler.setFormatter(logging.Formatter(LOG_FORMAT, datefmt=DATE_FORMAT))
    logger.addHandler(handler)
    logger.setLevel(level)
    logger.propagate = False
    return logger


def get_logger() -> logging.Logger:
    logger = logging.getLogger("reconnoid")
    if not logger.handlers:
        return setup_logging()
    return logger
