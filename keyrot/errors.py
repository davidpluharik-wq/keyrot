"""Errors raised by keyrot for unusable input or options."""

from __future__ import annotations


class KeyrotError(Exception):
    """Base class for errors reported as ``keyrot: <message>``."""


class InputError(KeyrotError):
    """A path, file or encoding could not be used."""


class DerError(ValueError):
    """Malformed DER or PEM key material."""
