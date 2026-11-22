"""Privacy-preserving ML inference for hospitals, with anonymous but linkable auth.

Three actors use this library:

* **Membership registry** (:class:`MembershipRegistry`) admits hospitals and
  publishes signed epochs (the anonymous ring).
* **Hospitals** (:class:`HospitalClient`) send encrypted features with a
  MAYO-based zero-knowledge linkable ring signature: the server learns that
  *some* member sent the request, and can rate-limit repeat senders, but not
  which hospital it is.
* **The server** (:class:`InferenceServer`) validates requests, runs the
  model, and returns ML-DSA-signed, encrypted predictions.

All speed/security trade-offs live in :class:`SecurityProfile`:
``SecurityProfile.demo()`` for a fast proof of concept, ``.real()`` for
real-world parameters, or :func:`load_profile` for ``config/ppml.toml``.

Research prototype: use synthetic data only. Not audited.
"""

from ppml_healthcare.backend import BackendInfo, ProofCost, check_backend, estimate_proof_cost
from ppml_healthcare.errors import (
    BackendError,
    BackendUnavailableError,
    KeystoreError,
    ModelArtifactMismatchError,
    PPMLHealthcareError,
    ProtocolRejectedError,
    RegistryConflictError,
    RegistryError,
    SchemaValidationError,
    UnknownMemberError,
    UntrustedEpochError,
)
from ppml_healthcare.hospital import (
    HospitalClient,
    HospitalCredential,
    export_credential,
    generate_hospital_credentials,
    import_credential,
)
from ppml_healthcare.models import TOY_RISK_MODEL_ID, TOY_RISK_SCHEMA, Predictor, toy_risk_predictor
from ppml_healthcare.profile import SecurityProfile, load_profile
from ppml_healthcare.protocol.validation import LatestEpochOnly, RecentEpochs
from ppml_healthcare.registry import (
    AuthorityKeys,
    FileRegistryStore,
    MembershipRegistry,
    RegistryStore,
    export_authority_keys,
    generate_authority_keys,
    import_authority_keys,
    verify_epoch,
)
from ppml_healthcare.schemas import (
    FeatureSchema,
    FeatureSpec,
    MembershipEpoch,
    ModelInfo,
    RequestEnvelope,
    ResponseEnvelope,
    ServerPublicKeys,
)
from ppml_healthcare.server import (
    InferenceServer,
    ServerKeys,
    export_server_keys,
    generate_server_keys,
    import_server_keys,
)
from ppml_healthcare.wire import (
    decode_epoch,
    decode_model_catalog,
    decode_request,
    decode_response,
    decode_server_public_keys,
    encode_epoch,
    encode_model_catalog,
    encode_request,
    encode_response,
    encode_server_public_keys,
)

__version__ = "0.2.0"

__all__ = [
    # profile and backend
    "SecurityProfile",
    "load_profile",
    "check_backend",
    "estimate_proof_cost",
    "BackendInfo",
    "ProofCost",
    # membership registry
    "MembershipRegistry",
    "AuthorityKeys",
    "generate_authority_keys",
    "export_authority_keys",
    "import_authority_keys",
    "verify_epoch",
    "RegistryStore",
    "FileRegistryStore",
    # hospital
    "HospitalClient",
    "HospitalCredential",
    "generate_hospital_credentials",
    "export_credential",
    "import_credential",
    # server
    "InferenceServer",
    "ServerKeys",
    "generate_server_keys",
    "export_server_keys",
    "import_server_keys",
    "LatestEpochOnly",
    "RecentEpochs",
    # models
    "Predictor",
    "FeatureSchema",
    "FeatureSpec",
    "ModelInfo",
    "TOY_RISK_MODEL_ID",
    "TOY_RISK_SCHEMA",
    "toy_risk_predictor",
    # messages and wire format
    "MembershipEpoch",
    "RequestEnvelope",
    "ResponseEnvelope",
    "ServerPublicKeys",
    "encode_request",
    "decode_request",
    "encode_response",
    "decode_response",
    "encode_epoch",
    "decode_epoch",
    "encode_model_catalog",
    "decode_model_catalog",
    "encode_server_public_keys",
    "decode_server_public_keys",
    # errors
    "PPMLHealthcareError",
    "SchemaValidationError",
    "ProtocolRejectedError",
    "UntrustedEpochError",
    "BackendError",
    "BackendUnavailableError",
    "KeystoreError",
    "ModelArtifactMismatchError",
    "RegistryError",
    "RegistryConflictError",
    "UnknownMemberError",
    "__version__",
]
