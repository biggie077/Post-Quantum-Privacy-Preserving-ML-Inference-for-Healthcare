"""Synthetic-only PPML inference research prototype.

The package exposes protocol building blocks; it is not production software.
"""

__version__ = "0.1.0"

from ppml_healthcare.config import Settings, load_settings
from ppml_healthcare.protocol.client import HospitalRequestBuilder, InMemoryPendingRequestStore
from ppml_healthcare.protocol.response import HospitalResponseHandler, ServerResponseBuilder
from ppml_healthcare.protocol.server import RequestInferenceProcessor
from ppml_healthcare.protocol.validation import OrderedRequestValidator

__all__ = [
    "Settings",
    "load_settings",
    "HospitalRequestBuilder",
    "InMemoryPendingRequestStore",
    "OrderedRequestValidator",
    "RequestInferenceProcessor",
    "ServerResponseBuilder",
    "HospitalResponseHandler",
    "run_demo",
]


def run_demo(settings: Settings, *, output=None) -> float:
    """Run the local demo, importing its CLI module only when called."""
    from ppml_healthcare.app import run_demo as _run_demo

    return _run_demo(settings, output=output)
