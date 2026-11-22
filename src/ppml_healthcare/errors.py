"""Exception hierarchy for the PPML healthcare library."""


class PPMLHealthcareError(Exception):
    """Base exception for this package."""


class SchemaValidationError(PPMLHealthcareError, ValueError):
    """Untrusted data or a parameter does not satisfy its schema."""


class BackendError(PPMLHealthcareError):
    """The native MAYO/RISC Zero backend failed or returned invalid output."""


class BackendUnavailableError(BackendError):
    """The native backend executable cannot be found or started."""


class ProtocolRejectedError(PPMLHealthcareError):
    """A protocol message failed validation, authentication or decryption."""


class UntrustedEpochError(ProtocolRejectedError):
    """A membership epoch is not signed by the expected registry authority."""


class KeystoreError(PPMLHealthcareError):
    """An exported key blob is malformed or the passphrase is wrong."""


class RegistryError(PPMLHealthcareError):
    """Base exception for membership and model registry operations."""


class RegistryConflictError(RegistryError):
    """An operation would silently replace registered state."""


class UnknownMemberError(RegistryError):
    """Revoking or rotating a hospital that is not a member."""


class ModelArtifactMismatchError(RegistryError):
    """Model artifact bytes do not match the registered digest."""
