"""Framework-neutral AHP handlers and optional ASGI/AnyIO transports.

``serve`` is the AnyIO stdio server (``agenthooksprotocol.server.stdio.serve``).
Import other transports explicitly: ``from agenthooksprotocol.server import asgi``.
"""

from . import auth, hooks
from .auth import (
    AccessToken as AccessToken,
    BearerAuthMiddleware as BearerAuthMiddleware,
    ProtectedResourceMetadata as ProtectedResourceMetadata,
    TokenVerifier as TokenVerifier,
    format_www_authenticate as format_www_authenticate,
    protected_resource_metadata_app as protected_resource_metadata_app,
)
from .stdio import serve

__all__ = [
    "AccessToken",
    "BearerAuthMiddleware",
    "ProtectedResourceMetadata",
    "TokenVerifier",
    "auth",
    "format_www_authenticate",
    "hooks",
    "protected_resource_metadata_app",
    "serve",
]
