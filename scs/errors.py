"""Shared exceptions for the whole suite (PLAN.md section 4.0)."""


class SCSError(Exception):
    """Base class for all errors in the suite."""


class IntegrityError(SCSError):
    """Ciphertext, tag, MAC, hash, or signature did not verify."""


class KeyStoreError(SCSError):
    """Key file missing, corrupt, or wrong password."""


class AuthenticationError(SCSError):
    """Bad credentials, unknown user, locked account, or invalid token."""


class RegistrationError(SCSError):
    """Username taken or password does not meet the policy."""


class ProtocolError(SCSError):
    """Malformed frame, unexpected message type, replay, or bad handshake."""
