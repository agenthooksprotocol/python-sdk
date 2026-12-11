"""Public asynchronous harness; schema validation and settlement stay canonical.

Capabilities use event-specific frozen host declarations.
Dispatch inputs are event-specific payload objects, not tool arguments alone.
Ordinary host authorization and domain validation remain the caller's job.
"""

from __future__ import annotations

from typing import Any, Callable, Generic, Mapping, TypeVar, cast, overload
from types import TracebackType
from .codec import ValueCodecs, Codec, Candidate, _decode_preserving
from .response import ContextualResponse
from .event import Event, EventType, Harness
from .capability import HostCapabilities
from ._host_metadata import HostManifestMetadata
from . import _models as models
from ._outcomes import decode_event, decode_candidate, decode_response
from .permission import Permission
from .auth import AuthProvider, SecretResolver
from .state import Flow
from .diagnostics import Code
from ._diagnostics import (
    Diagnostic,
    ContentPreparationError,
    ContentPreparationTimeout,
    _is_timeout,
    auth_failure,
    delivery_diagnostic,
)

from copy import deepcopy
from collections import deque
from contextlib import asynccontextmanager
from functools import wraps
from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4
from weakref import WeakSet
import contextvars
import logging
import time

import anyio
from jsonschema import FormatChecker

from .runtime import (
    BackendRPCError,
    OperationCancelledError,
    ProtocolError,
    Validator,
    _apply_response,
    _json_equal,
    _merge_effect_value,
)
from .generated import PROTOCOL_VERSION
from .lifecycle import Lifecycle
from .lineage import TaskLineage
from ._boundaries import BoundaryMixin
from ._content import ContentContext, ContentSources, merge_effective, project_content
from .attachment import Attachment, AttachmentContents
from ._content import at, put

T = TypeVar("T")
Operation = TypeVar("Operation", bound=Callable[..., Any])


class HooksClosedError(OperationCancelledError):
    """The harness closed before its operation could complete."""

    code = Code.CANCELLED


def _owned_operation(method: Operation) -> Operation:
    @wraps(method)
    async def run(self, *args, **kwargs):
        if method.__name__ == "dispatch":
            payload = args[1] if len(args) > 1 else kwargs.get("input")
            if isinstance(payload, dict) and not hasattr(payload, "content_sources"):
                from ._models import _normalize_owned_input
                from ._boundaries import CONTENT_SOURCE_SLOTS

                class HostInput(dict):
                    @property
                    def content_sources(self):
                        return self._content_sources

                    def to_wire(self):
                        return dict(self)

                name = args[0] if args else kwargs["event_name"]
                normalized = HostInput(payload)
                roots = {
                    path[0]: [path[0]]
                    for kind, path in CONTENT_SOURCE_SLOTS.values()
                    if kind == name
                }
                from .lifecycle import _content_items
                from ._models import OwnedAttachment

                parts = list(_content_items(dict(payload, type=name)))
                fresh = {
                    owner
                    for part in parts
                    if isinstance(part, dict)
                    for child in part.values()
                    for owner in [
                        child.source if isinstance(child, OwnedAttachment) else child
                    ]
                    if isinstance(owner, Attachment)
                    and not owner._claimed
                    and not owner._closed
                }

                try:
                    _normalize_owned_input(normalized, name, roots)
                except BaseException:
                    with anyio.CancelScope(shield=True):
                        for owner in fresh:
                            await owner.aclose()
                    raise
                payload = normalized
                if len(args) > 1:
                    args = (args[0], payload, *args[2:])
                else:
                    kwargs["input"] = payload
            bindings = getattr(payload, "content_sources", None)
            if bindings:
                try:
                    if kwargs.get("sources") is not None:
                        raise TypeError("Use input-bound sources or sources=, not both")
                    kwargs["sources"] = ContentSources(
                        bindings, uploads=kwargs.get("uploads")
                    )
                except BaseException:
                    with anyio.CancelScope(shield=True):
                        for source in set(bindings.values()):
                            if (
                                isinstance(source, Attachment)
                                and not source._claimed
                                and not source._closed
                            ):
                                await source.aclose()
                    raise
        sources = kwargs.get("sources")
        owned = (
            {
                slot: source
                for slot, source in sources.bindings.items()
                if isinstance(source, Attachment)
            }
            if sources is not None
            else {}
        )
        foreign = {
            source for source in owned.values() if source._claimed or source._closed
        }
        if foreign:
            # A rejected mixed submission still transfers its fresh resources.
            # Never close or mutate resources held by an earlier invocation.
            sources = ContentSources(
                {
                    slot: source
                    for slot, source in sources.bindings.items()
                    if source not in foreign
                }
            )
            owned = {
                slot: source for slot, source in owned.items() if source not in foreign
            }
        for source in owned.values():
            source._claimed = True
        published = False
        entered = False
        result = None
        try:
            async with self._operation():
                entered = True
                try:
                    if foreign:
                        raise ProtocolError("Attachment already transferred or closed")
                    if owned:
                        payload = args[1] if len(args) > 1 else kwargs.get("input")
                        wire = deepcopy(
                            payload.to_wire()
                            if hasattr(payload, "to_wire")
                            else payload
                        )
                        for slot in owned:
                            item = at(wire, sources._slots[slot][1])
                            if "body" in item and item["body"] != {
                                "ref": "ahp:owned:pending"
                            }:
                                raise ProtocolError(
                                    "Owned attachments require items without existing body references"
                                )
                            # Pending local identities never enter a wire request or result.
                            item.pop("body", None)
                            item["selection"] = "metadata"
                        if len(args) > 1:
                            args = (args[0], wire, *args[2:])
                        else:
                            kwargs["input"] = wire
                    result = await method(self, *args, **kwargs)
                    if owned:
                        effective = {}
                        for slot, source in sources.bindings.items():
                            if not isinstance(source, Attachment):
                                continue
                            path = sources._slots[slot][1]
                            try:
                                current = at(result.event, path)
                                original = sources._item_metadata[slot]
                            except (KeyError, IndexError, TypeError):
                                continue
                            if current.get("id") == original.get("id") and (
                                "body" not in current
                                or current["body"]["ref"] in sources._references
                            ):
                                effective[slot] = source
                        metadata = {
                            slot: deepcopy(at(result.event, sources._slots[slot][1]))
                            for slot in effective
                        }
                        if any(
                            "body" in item
                            and item["body"]["ref"] not in sources._references
                            for item in metadata.values()
                        ):
                            raise ProtocolError(
                                "Effective content no longer represents the owned attachment"
                            )
                        result.attachments._bindings.update(effective)
                        result.attachments._metadata.update(metadata)
                        sources.bindings = {
                            slot: source
                            for slot, source in sources.bindings.items()
                            if slot not in effective
                        }
                    if sources is not None:
                        with anyio.CancelScope(shield=True):
                            await sources.aclose()
                    await anyio.lowlevel.checkpoint()
                    published = True
                    return result
                finally:
                    # Join cleanup before the operation signals completion to close().
                    with anyio.CancelScope(shield=True):
                        if sources is not None:
                            await sources.aclose()
                        if not published and owned:
                            await AttachmentContents(owned).aclose()
                        if not published and isinstance(result, HookResult):
                            await result.aclose()
        finally:
            if not entered and sources is not None:
                with anyio.CancelScope(shield=True):
                    await sources.aclose()

    return cast(Operation, run)


InputT = TypeVar("InputT")
ResultT = TypeVar("ResultT")
ProvenanceT = TypeVar("ProvenanceT")


@dataclass
class HookResult(Generic[InputT, ResultT, ProvenanceT]):
    """Committed settlement with schema-owned typed consumer views.

    Host values use caller codecs; reducer bookkeeping is private.
    Decoding never rolls back accepted effects or grants host authorization.
    """

    event: Event
    _state: dict[str, Any] = field(repr=False)
    accepted_responses: list[ContextualResponse] = field(default_factory=list)
    diagnostics: list[Diagnostic] = field(default_factory=list)

    attachments: AttachmentContents = field(
        default_factory=lambda: AttachmentContents({})
    )

    _value_codecs: ValueCodecs = field(default_factory=ValueCodecs, repr=False)

    _contextual_response: ContextualResponse | None = field(default=None, repr=False)

    @property
    def input(self) -> InputT:
        codec = self._value_codecs.input
        return cast(
            InputT,
            deepcopy(self._state.get("input", {}))
            if codec is None
            else _decode_preserving(codec, self._state.get("input", {})),
        )

    @property
    def candidate(self) -> Candidate[ResultT, ProvenanceT] | None:
        candidate = decode_candidate(self.event["type"], self._state.get("candidate"))
        if candidate is None:
            return None
        value = candidate.value
        provenance = candidate.get("provenance")
        if self._value_codecs.result is not None:
            value = _decode_preserving(self._value_codecs.result, value)
        if self._value_codecs.provenance is not None and "provenance" in candidate:
            provenance = _decode_preserving(self._value_codecs.provenance, provenance)
        fields = {
            key: deepcopy(value)
            for key, value in candidate.items()
            if key not in ("value", "provenance")
        }
        decoded = Candidate[ResultT, ProvenanceT](
            value=cast(ResultT, value), additional_properties=fields
        )
        if "provenance" in candidate:
            decoded.provenance = cast(ProvenanceT, provenance)
        return decoded

    @property
    def has_result(self) -> bool:
        """Distinguish a supplied null result from no deliverable result."""
        return "result" in self._state

    @property
    def result(self) -> ResultT:
        """Decode a present result; absence raises KeyError, not a null sentinel."""
        value = deepcopy(self._state["result"])
        if self._value_codecs.result is not None:
            return _decode_preserving(self._value_codecs.result, value)
        candidate = decode_candidate(self.event["type"], {"value": value})
        assert candidate is not None
        return cast(ResultT, candidate.value)

    async def aclose(self) -> None:
        await self.attachments.aclose()

    async def __aenter__(self) -> HookResult:
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    @property
    def permission(self) -> Permission:
        return Permission(self._state.get("permission", "none"))

    @property
    def flow(self) -> Flow | None:
        """Settled flow control; None means no supplied flow state."""
        return Flow(self._state["flow"]) if "flow" in self._state else None

    @property
    def instructions(self) -> list[str] | None:
        """Accumulated continuation instructions; None differs from explicit []."""
        return deepcopy(self._state.get("continuationInstructions"))

    @property
    def continuation_remaining(self) -> int | None:
        """Settled continuation budget, or None when no budget is declared."""
        return self._state.get("continuationRemaining")

    @property
    def interrupted(self) -> bool:
        return bool(self._state.get("interrupted", False))

    @property
    def messages(self) -> list[models.MessageEffect]:
        """Diagnostic message effects, not conversational CanonicalMessages."""
        return [
            models.MessageEffect(text=text) for text in self._state.get("messages", [])
        ]

    @property
    def injections(self) -> list[models.InjectEffect]:
        """Complete injection envelopes, including target and delivery timing."""
        return [
            models.InjectEffect.from_dict(deepcopy(value))
            for value in self._state.get("injections", [])
        ]

    def _decode_settlement(self) -> None:
        # Stage every projection first. A failed decode is an error, not a
        # failure-policy fallback or an apparently authorized partial result.
        try:
            event = decode_event(self.event)
            _ = self.candidate
            _ = self.flow
            _ = self.instructions
            _ = self.continuation_remaining
            _ = self.messages
            _ = self.injections
            responses = [
                decode_response(event["type"], value)
                for value in self.accepted_responses
            ]
            _ = self.input if self._value_codecs.input is not None else None
            _ = self.result if self.has_result else None
        except Exception as exc:
            raise SettlementDecodeError(self) from exc
        self.event = event
        self.accepted_responses = responses


class SettlementDecodeError(ProtocolError):
    """Canonical settlement is retained, but no typed consumer outcome exists.

    ``settlement`` is diagnostic committed wire state, not execution authority.
    """

    def __init__(self, settlement: HookResult[Any, Any, Any]) -> None:
        super().__init__("Cannot decode committed settlement")
        self.settlement = settlement


class PendingInvocation:
    """A single canonical lifecycle, with acquisition separate from acceptance."""

    def __init__(
        self,
        request: dict[str, Any],
        validator: Validator,
        transport: Any,
        content: ContentContext | None = None,
        owner: Hooks | None = None,
        value_codecs: ValueCodecs | None = None,
    ) -> None:
        self._owner = owner
        self.request = deepcopy(request)
        self.transport = transport
        self.value_codecs = value_codecs or ValueCodecs()
        self.value_codecs._validate_event(self.request["params"]["event"])
        self.value_codecs._validate_candidate(
            self.request["params"].get("state", {}).get("candidate")
        )
        self.lifecycle = Lifecycle(
            validator,
            include_staged=True,
            validate_operation=self.value_codecs._validate_event,
            validate_candidate=self.value_codecs._validate_candidate,
        )
        self.lifecycle.send(self.request)
        self.content = content
        self._content_bound = content is not None
        self.prepared_content = None
        self.response = None
        self.contextual_response = None
        self.result = None
        self._scope = None

    @asynccontextmanager
    async def _operation(self):
        if self._owner is None:
            yield
        else:
            async with self._owner._operation():
                yield

    def _retire_content(self):
        if self.prepared_content is not None:
            self.prepared_content.retire()
            self.prepared_content = None
        if self.request["id"] in self.lifecycle.terminal or (
            self._owner is not None and self._owner._closed
        ):
            # Bound callbacks can retain an entire caller-owned content store.
            # Detach them; never clear or otherwise mutate that shared store.
            self.content = None

    def _check_open(self):
        if self._owner is not None and self._owner._closed:
            raise HooksClosedError("Hooks is closed")

    @_owned_operation
    async def acquire(self) -> dict[str, Any] | None:
        if self.transport is None:
            raise RuntimeError("No transport configured")
        if self._scope is not None:
            raise RuntimeError("Invocation already has an active acquisition")
        with anyio.CancelScope() as scope:
            self._scope = scope
            try:
                if self.content is not None:
                    self.prepared_content = await self._prepare_content()
                response = await self.transport.request(deepcopy(self.request))
                if not self.receive(response):
                    if self.lifecycle.terminal.get(self.request["id"]) == "cancelled":
                        raise OperationCancelledError(
                            "Invocation cancelled before acceptance"
                        )
                    raise ProtocolError("Response was not admitted for this invocation")
                return response
            except BaseException as exc:
                if isinstance(exc, anyio.get_cancelled_exc_class()):
                    self.lifecycle.cancel(self.request["id"])
                self._retire_content()
                raise
            finally:
                self._scope = None
        return None

    def receive(self, response: dict[str, Any]) -> bool:
        self._check_open()
        accepted = self.lifecycle.receive(self.request, response)
        if accepted:
            self.response = deepcopy(response)
            self.contextual_response = deepcopy(
                self.lifecycle.staged[self.request["id"]]
            )
        return accepted

    def accept(self, *, fallback: bool = False) -> HookResult | None:
        self._check_open()
        if self._content_bound:
            raise RuntimeError(
                "Content-bound invocations require await accept_content()"
            )
        state = self.lifecycle.accept(self.request["id"], fallback=fallback)
        return self._publish(state, fallback)

    @_owned_operation
    async def accept_content(self, *, fallback: bool = False) -> HookResult | None:
        if not self._content_bound:
            return self.accept(fallback=fallback)
        if self._scope is not None:
            raise RuntimeError("Invocation already has an active operation")
        if self.request["id"] in self.lifecycle.terminal:
            self._retire_content()
            return None
        if fallback:
            try:
                return self._publish(
                    self.lifecycle.accept(self.request["id"], fallback=True), True
                )
            finally:
                self._retire_content()
        token = None
        with anyio.CancelScope() as scope:
            self._scope = scope
            try:
                if self.prepared_content is None:
                    self.prepared_content = await self._prepare_content()
                prepared = self.lifecycle.prepare_accept(
                    self.request["id"], fallback=fallback, content=self.prepared_content
                )
                if prepared is None:
                    return None
                token, state = prepared
                try:
                    state = await self.prepared_content.finalize(state)
                    self.value_codecs._validate_event(state["event"])
                    self.value_codecs._validate_candidate(state.get("candidate"))
                except OperationCancelledError:
                    raise
                except TimeoutError:
                    raise ContentPreparationTimeout(
                        "Selected content timed out"
                    ) from None
                except Exception as exc:
                    raise ContentPreparationError(
                        "Content finalization failed", cause=exc
                    ) from None
                committed = self.lifecycle.commit_accept(
                    self.request["id"], token, state
                )
                return self._publish(committed, fallback)
            except BaseException as exc:
                if isinstance(exc, anyio.get_cancelled_exc_class()):
                    self.lifecycle.cancel(self.request["id"])
                elif token is not None:
                    self.lifecycle.abort_accept(self.request["id"], token)
                raise
            finally:
                self._scope = None
                self._retire_content()
        return None

    async def _prepare_content(self):
        try:
            return await self.content.prepare(self.request, self.lifecycle.validator)
        except OperationCancelledError:
            raise
        except TimeoutError:
            raise ContentPreparationTimeout("Selected content timed out") from None
        except Exception as exc:
            raise ContentPreparationError(
                "Content preparation failed", cause=exc
            ) from None

    def _publish(
        self, state: dict[str, Any] | None, fallback: bool
    ) -> HookResult | None:
        if state is None:
            return None
        event = deepcopy(state.get("event", self.request["params"]["event"]))
        if "tool" in event:
            event["tool"]["input"] = deepcopy(state["input"])
        state.pop("executed", None)
        self.result = HookResult(
            event, state, [] if fallback else [deepcopy(self.response)]
        )
        if self.prepared_content is not None and not fallback:
            self.result.attachments = self.prepared_content.contents(event)
        self.result._value_codecs = self.value_codecs
        self.result._contextual_response = (
            None if fallback else self.contextual_response
        )
        self.result._decode_settlement()
        return self.result

    def cancel(self) -> bool:
        cancelled = self.lifecycle.cancel(self.request["id"])
        if self._scope is not None:
            self._scope.cancel()
        else:
            self._retire_content()
        return cancelled

    def observe(
        self, subscription: str = "public", *, items: list[Any] | None = None
    ) -> dict[str, Any]:
        return self.lifecycle.observe(self.request, subscription, items=items)


def _matches(selector, event):
    return (
        selector == event
        or selector == "*"
        or (selector.endswith(".*") and event.startswith(selector[:-1]))
    )


def _narrows(value, maximum):
    if isinstance(value, dict):
        return isinstance(maximum, dict) and all(
            key in maximum and _narrows(item, maximum[key])
            for key, item in value.items()
        )
    if isinstance(value, list):
        return isinstance(maximum, list) and all(item in maximum for item in value)
    if isinstance(value, bool):
        return isinstance(maximum, bool) and (not value or maximum)
    if isinstance(value, (int, float)) and not isinstance(maximum, bool):
        return isinstance(maximum, (int, float)) and value <= maximum
    return value == maximum


_project = project_content


_CONFIGURATION_TIMEOUT_SECONDS = 5.0
_LOCAL_SECRET_REFERENCES = ("tokenEnv", "tokenRef", "clientSecretRef")
_METHOD_NOT_FOUND = -32601
_log = logging.getLogger(__name__)
# Monotonic seconds for configuration backoff; patched by tests.
_now = time.monotonic


@dataclass
class _Skip:
    """A backend skipped by discovery and the conditions to re-attempt it."""

    diagnostic: dict[str, Any]
    # Seconds of the current backoff, and when it ends; None never retries on
    # backoff (non-retryable code, or an auth cause whose recovery is not retry).
    delay: float
    retry_at: float | None
    # Host prepare generation observed when the attempt started; None when the
    # backend's auth provider does not report prepares or the code is final.
    prepared: object = None


def _skip_diagnostic(backend_id: str, code: str, auth: Any) -> dict[str, Any]:
    """A credential-free skip diagnostic; auth causes add code and recovery."""
    diagnostic: dict[str, Any] = {"backend": backend_id, "code": code, "reason": code}
    if auth is not None:
        diagnostic["auth_error"] = auth.code
        diagnostic["recovery"] = auth.recovery
        diagnostic["required_scopes"] = list(auth.required_scopes)
    return diagnostic


class _Background:
    """An SDK-owned discovery task: its cancel scope, completion and error."""

    def __init__(self) -> None:
        self.scope = anyio.CancelScope()
        self.done = anyio.Event()
        self.error: Exception | None = None
        # The asyncio Task must stay referenced while it runs.
        self.handle: Any = None


def _configuration_failure(exc: Exception) -> str:
    """Skip code for a failed discovery; auth causes are always unavailable."""
    from .auth import TransportFailure

    if auth_failure(exc) is not None:
        return "configuration_unavailable"
    if isinstance(exc, BackendRPCError):
        return (
            "configuration_invalid"
            if exc.code == _METHOD_NOT_FOUND
            else "configuration_unavailable"
        )
    if isinstance(exc, TransportFailure) or _is_timeout(exc):
        return "configuration_unavailable"
    if isinstance(exc, ProtocolError):
        # Uncorrelated, malformed or version-incompatible configuration.
        return "configuration_invalid"
    return "configuration_unavailable"


class Hooks(BoundaryMixin):
    def __init__(
        self,
        config: dict[str, Any],
        *,
        source: str,
        harness: Harness,
        capabilities: HostCapabilities,
        manifest_metadata: HostManifestMetadata | None = None,
        transport: Any = None,
        resolve_credential: SecretResolver | None = None,
        auth: Any = None,
        auth_provider: AuthProvider | Any | None = None,
        header_resolver: Any = None,
        max_concurrent_uploads: int = 8,
        inherit_environment: bool = False,
        configuration_retry_backoff: float = 30.0,
        configuration_retry_max_backoff: float = 3600.0,
    ) -> None:
        if not isinstance(capabilities, HostCapabilities):
            raise TypeError("capabilities must be HostCapabilities")
        if manifest_metadata is not None and not isinstance(
            manifest_metadata, HostManifestMetadata
        ):
            raise TypeError("manifest_metadata must be HostManifestMetadata")
        self._configure(
            config,
            source=source,
            harness=harness,
            declarations=capabilities.to_wire(),
            manifest_metadata=manifest_metadata,
            transport=transport,
            resolve_credential=resolve_credential,
            auth=auth,
            auth_provider=auth_provider,
            header_resolver=header_resolver,
            max_concurrent_uploads=max_concurrent_uploads,
            inherit_environment=inherit_environment,
            configuration_retry_backoff=configuration_retry_backoff,
            configuration_retry_max_backoff=configuration_retry_max_backoff,
        )

    def _configure(
        self,
        config: dict[str, Any],
        *,
        source: str,
        harness: Harness,
        declarations: dict[EventType, Any],
        manifest_metadata: HostManifestMetadata | None = None,
        transport: Any = None,
        resolve_credential: SecretResolver | None = None,
        auth: Any = None,
        auth_provider: AuthProvider | Any | None = None,
        header_resolver: Any = None,
        max_concurrent_uploads: int = 8,
        inherit_environment: bool = False,
        configuration_retry_backoff: float = 30.0,
        configuration_retry_max_backoff: float = 3600.0,
    ) -> None:
        if not isinstance(inherit_environment, bool):
            raise TypeError("inherit_environment must be a bool")
        for value in (configuration_retry_backoff, configuration_retry_max_backoff):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not 0 < value < float("inf")
            ):
                raise ValueError("configuration retry backoff must be positive")
        if configuration_retry_max_backoff < configuration_retry_backoff:
            raise ValueError("configuration retry max backoff is below the initial")
        self._retry_backoff = float(configuration_retry_backoff)
        self._retry_max_backoff = float(configuration_retry_max_backoff)
        self._inherit_environment = inherit_environment
        if (
            isinstance(max_concurrent_uploads, bool)
            or not isinstance(max_concurrent_uploads, int)
            or max_concurrent_uploads <= 0
        ):
            raise ValueError("max_concurrent_uploads must be a positive integer")
        self.max_concurrent_uploads = max_concurrent_uploads
        self._upload_limiter = anyio.Semaphore(max_concurrent_uploads)
        self.validator = Validator()
        self._lineage = TaskLineage(self.validator)
        from .headers import validate_headers

        registered_backends = (
            config.get("hooks", []) if isinstance(config, dict) else []
        )
        for backend in (
            registered_backends if isinstance(registered_backends, list) else []
        ):
            transport_config = (
                backend.get("transport", {}) if isinstance(backend, dict) else {}
            )
            if (
                isinstance(transport_config, dict)
                and transport_config.get("type") == "http"
            ):
                validate_headers(transport_config.get("headers", {}))
        self._header_resolver = header_resolver
        self._resolve_credential = resolve_credential
        self.validator.validate("registration", config)
        if (
            not isinstance(source, str)
            or not source
            or not FormatChecker().conforms(source, "uri")
        ):
            raise ProtocolError("source must be an absolute URI")
        if not isinstance(harness, Harness):
            raise TypeError("harness must be Harness")
        identity = deepcopy(dict(harness))
        common = self.validator.validators["common.schema.json"]
        if not common.evolve(
            schema={"$ref": common.schema["$id"] + "#/$defs/harness"}
        ).is_valid(identity):
            raise ProtocolError("harness must contain canonical name and version")
        self._harness = identity
        self._pending: WeakSet[PendingInvocation] = WeakSet()
        self.config = deepcopy(config)
        self.source = source
        self.capabilities = deepcopy(declarations)
        from .auth import EnvironmentAuthProvider

        self._auth = auth
        self._auth_provider = (
            auth_provider
            if auth_provider is not None
            else EnvironmentAuthProvider(resolve_credential=resolve_credential)
        )
        ids = set()
        for event, declaration in self.capabilities.items():
            modes = declaration.get("modes") if isinstance(declaration, dict) else None
            if (
                not isinstance(modes, list)
                or not modes
                or any(m not in ("intercept", "observe") for m in modes)
            ):
                raise ProtocolError("Every event requires explicit modes")
            if "intercept" in modes:
                if "capabilities" not in declaration:
                    raise ProtocolError("Interception requires explicit capabilities")
        self._manifest = self._derive_manifest(manifest_metadata)
        for backend in self.config["hooks"]:
            if backend["id"] in ids:
                raise ProtocolError("Duplicate backend ID")
            ids.add(backend["id"])
            for subscription in backend.get("subscriptions", []):
                for selector in subscription["events"]:
                    matched = [e for e in self.capabilities if _matches(selector, e)]
                    if not matched or any(
                        subscription["mode"] not in self.capabilities[e]["modes"]
                        for e in matched
                    ):
                        raise ProtocolError("Unsupported event or delivery mode")
        self._injected = transport
        self._transports = {}
        self._ready = False
        # Registration order, and the backends discovery skipped, by ID.
        self._registered = deepcopy(self.config["hooks"])
        self._skipped: dict[str, _Skip] = {}
        self._retrying: set[str] = set()
        self._tasks: set[_Background] = set()
        self._initializing: _Background | None = None
        self._retry_task: _Background | None = None
        self._owned = []
        self._ready_lock = anyio.Lock()
        self._closed = False
        self._close_lock = anyio.Lock()
        self._operations: list[dict[str, Any]] = []
        self._observations: list[dict[str, Any]] = []
        self._observation_diagnostics: deque[dict[str, Any]] = deque(maxlen=256)

    def subscribes(self, event: EventType) -> bool:
        """Report static intercept or observation interest, not delivery or permission.

        Payload-dependent filters are conservatively ignored. This lookup does
        not prepare input, initialize transports, or contact a backend.
        """
        declaration = self.capabilities.get(event)
        if declaration is None:
            return False
        if self._pending_discovery():
            return True
        return any(
            subscription["mode"] in declaration["modes"]
            and any(_matches(selector, event) for selector in subscription["events"])
            for backend in self.config["hooks"]
            for subscription in backend.get("subscriptions", [])
        )

    def intercepts(self, event: EventType) -> bool:
        """Report whether any intercept subscription the host granted selects the event.

        Payload-dependent filters are not evaluated.
        """
        declaration = self.capabilities.get(event)
        if declaration is None or "intercept" not in declaration["modes"]:
            return False
        if self._pending_discovery():
            return True
        return any(
            subscription["mode"] == "intercept"
            and any(_matches(selector, event) for selector in subscription["events"])
            for backend in self.config["hooks"]
            for subscription in backend.get("subscriptions", [])
        )

    @property
    def manifest(self) -> dict[str, Any]:
        """Return a detached snapshot of the configured static host manifest."""
        return deepcopy(self._manifest)

    def _derive_manifest(
        self, metadata: HostManifestMetadata | None = None
    ) -> dict[str, Any]:
        # The schema catalogue bounds coverage; omitted declarations never grant modes.
        schema = self.validator.validators["capabilities-response.schema.json"].schema
        shape = schema["allOf"][1]["properties"]["result"]["properties"]["manifest"]
        names = shape["properties"]["events"]["items"]["properties"]["event"]["enum"]
        result = {
            "events": [
                {
                    "event": name,
                    **(
                        deepcopy(grant)
                        if "intercept" in grant["modes"]
                        else {"modes": deepcopy(grant["modes"])}
                    ),
                }
                for name, grant in self.capabilities.items()
            ],
            "gaps": [
                {"path": "events." + name, "reason": "Event not declared by the host"}
                for name in names
                if name not in self.capabilities
            ],
            "transports": [],
            "authentication": [],
            "toolPaths": [],
            "contentCategories": [],
            "limits": {},
            "managedPolicy": {"scopes": [], "disableable": True},
            "correlationIdentityFields": ["event.source", "event.id"],
        }
        supplied = metadata.to_wire() if metadata is not None else {}
        result.update(deepcopy(supplied))
        # Event declarations provide no evidence for omitted host-level facilities.
        result["gaps"].extend(
            {
                "path": name,
                "reason": "Not declared by host metadata",
            }
            for name in (
                "transports",
                "authentication",
                "toolPaths",
                "contentCategories",
                "limits",
                "managedPolicy",
            )
            if name not in supplied
        )
        return result

    async def __aenter__(self) -> Hooks:
        async with self._operation():
            await self._ensure_ready()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.aclose()

    def _pending_discovery(self) -> bool:
        """Discovery may still add routes: before initialization, or a retry is due."""
        if not self._ready:
            return any("subscriptions" not in b for b in self.config["hooks"])
        return self._retry_due()

    def _auth_for(self, backend: dict[str, Any]) -> Any:
        if isinstance(self._auth, dict):
            return self._auth.get(backend["id"])
        return self._auth

    def _transport_for(self, backend: dict[str, Any]) -> Any:
        """The event transport for a backend; a created one is owned."""
        backend_auth = self._auth_for(backend)
        if self._injected is not None:
            transport = (
                self._injected[backend["id"]]
                if isinstance(self._injected, dict)
                else self._injected
            )
            from .transports.http import HTTPTransport

            config = backend["transport"]
            if (
                config["type"] == "http"
                and (config.get("headers") or backend_auth is not None)
                and isinstance(transport, HTTPTransport)
            ):
                from .auth import AuthenticatedHTTPTransport

                # Keep borrowed client lifetime and programmatic metadata,
                # but do not bypass the registration's endpoint scope.
                if transport.url != config["url"]:
                    raise ProtocolError("HTTP registration endpoint mismatch")
                transport = AuthenticatedHTTPTransport(
                    config["url"],
                    backend=backend,
                    resolve_credential=(
                        self._resolve_credential
                        if self._resolve_credential is not None
                        else getattr(transport, "resolve_credential", None)
                    ),
                    client=transport._ready(),
                    headers=transport.headers,
                    auth=backend_auth if backend_auth is not None else transport.auth,
                    auth_provider=getattr(
                        transport, "auth_provider", self._auth_provider
                    ),
                    header_resolver=self._header_resolver
                    or getattr(transport, "header_resolver", None),
                    validator=self.validator,
                )
            return transport
        config = backend["transport"]
        if config["type"] == "stdio":
            from .transports import StdioTransport

            transport = StdioTransport(
                config["command"],
                config.get("args", []),
                lifecycle=config["lifecycle"],
                cwd=config.get("cwd"),
                env=config.get("env"),
                inherit_environment=self._inherit_environment,
            )
        else:
            from .auth import AuthenticatedHTTPTransport

            transport = AuthenticatedHTTPTransport(
                config["url"],
                backend=backend,
                resolve_credential=self._resolve_credential,
                auth=backend_auth,
                auth_provider=self._auth_provider,
                header_resolver=self._header_resolver,
                validator=self.validator,
            )
        self._owned.append(transport)
        return transport

    async def _release(self, transport: Any) -> None:
        if transport in self._owned:
            with anyio.CancelScope(shield=True):
                await transport.aclose()
            self._owned.remove(transport)

    def _prepared(self, backend: dict[str, Any], transport: Any) -> object:
        """The host prepare generation for a backend's HTTP event endpoint.

        None when the backend is not HTTP or its auth provider does not report
        prepare generations.
        """
        config = backend["transport"]
        if config["type"] != "http":
            return None
        provider = getattr(transport, "auth_provider", None) or self._auth_provider
        generation = getattr(provider, "prepared_generation", None)
        if not callable(generation):
            return None
        try:
            return generation(backend["id"], config["url"])
        except Exception:
            # An unreportable prepare state only loses the early re-attempt.
            return None

    def _eligible(self, ident: str, skip: _Skip) -> tuple[bool, bool]:
        """Whether a skipped backend may be re-attempted, and whether a host
        prepare made it eligible (which resets its backoff)."""
        if (
            skip.diagnostic["code"] != "configuration_unavailable"
            or ident in self._retrying
        ):
            return False, False
        if skip.prepared is not None:
            backend = next(b for b in self._registered if b["id"] == ident)
            current = self._prepared(backend, self._transport_hint(backend))
            if current is not None and current != skip.prepared:
                return True, True
        return skip.retry_at is not None and _now() >= skip.retry_at, False

    def _transport_hint(self, backend: dict[str, Any]) -> Any:
        """A borrowed transport that may carry its own auth provider, or None."""
        if self._injected is None:
            return None
        if isinstance(self._injected, dict):
            return self._injected.get(backend["id"])
        return self._injected

    def _retry_due(self) -> bool:
        return any(
            self._eligible(ident, skip)[0] for ident, skip in self._skipped.items()
        )

    def _background(
        self, work: Callable[[], Any], *, report: bool = False
    ) -> _Background:
        """Run discovery as an SDK-owned task tied to this Hooks' lifetime.

        Caller cancellation and event deadlines never reach it; `aclose`
        cancels and joins it. Each discovery is bounded by its own deadline.
        It runs in a copy of the caller's context. A `report` task has no
        waiter, so its failure is logged by type name (never its message).
        """
        from .transports.stdio import _spawn

        task = _Background()

        async def run() -> None:
            try:
                with task.scope:
                    async with self._ready_lock:
                        if not self._closed:
                            await work()
            except Exception as exc:  # noqa: BLE001 - a detached task must not crash the loop
                # Includes OperationCancelledError raised by a transport.
                task.error = exc
                if report:
                    _log.warning(
                        "AHP configuration re-attempt failed: %s", type(exc).__name__
                    )
            finally:
                self._tasks.discard(task)
                if self._retry_task is task:
                    self._retry_task = None
                task.done.set()

        self._tasks.add(task)
        task.handle = _spawn(run, contextvars.copy_context())
        return task

    async def _ensure_ready(self):
        if self._closed:
            raise RuntimeError("Hooks is closed")
        if not self._ready:
            # One shared initialization; a cancelled waiter leaves it running
            # so the next admission resumes it rather than starting over.
            task = self._initializing
            if task is None:
                task = self._initializing = self._background(self._initialize)
            await task.done.wait()
            if self._closed:
                raise RuntimeError("Hooks is closed")
            if task.error is not None:
                if self._initializing is task:
                    self._initializing = None
                raise task.error
            return
        if self._retry_task is None and self._retry_due():
            # The triggering and concurrent events keep the current routes.
            self._retry_task = self._background(self._retry_skipped, report=True)

    async def _initialize(self) -> None:
        active = []
        for backend in self.config["hooks"]:
            admitted = await self._admit(backend)
            if admitted is not None:
                active.append(admitted[0])
                self._transports[backend["id"]] = admitted[1]
        self.config["hooks"] = active
        self._ready = True

    async def _admit(
        self, backend: dict[str, Any], *, reset: bool = False
    ) -> tuple[dict[str, Any], Any] | None:
        """Resolve one backend's routes, or record why discovery skipped it."""
        if "subscriptions" in backend:
            return backend, self._transport_for(backend)
        try:
            transport = self._transport_for(backend)
        except Exception as exc:
            # Local configuration cannot build the transport: final, not retried.
            _log.warning(
                "AHP configuration transport unavailable: %s", type(exc).__name__
            )
            self._record_skip(
                _skip_diagnostic(backend["id"], "configuration_invalid", None),
                None,
                reset=reset,
            )
            return None
        # Observe the prepare generation before contacting the backend, so a
        # prepare completing during this attempt makes it eligible again.
        prepared = self._prepared(backend, transport)
        try:
            subscriptions, diagnostic = await self._discover_configuration(
                backend, transport
            )
        except BaseException:
            await self._release(transport)
            raise
        if subscriptions:
            resolved = deepcopy(backend)
            resolved["subscriptions"] = subscriptions
            return resolved, transport
        await self._release(transport)
        assert diagnostic is not None
        self._record_skip(diagnostic, prepared, reset=reset)
        return None

    def _record_skip(
        self, diagnostic: dict[str, Any], prepared: object, *, reset: bool
    ) -> None:
        previous = self._skipped.get(diagnostic["backend"])
        delay = (
            self._retry_backoff
            if previous is None or reset
            else min(previous.delay * 2, self._retry_max_backoff)
        )
        retryable = diagnostic["code"] == "configuration_unavailable"
        backoff = retryable and diagnostic.get("recovery", "retry") == "retry"
        self._skipped[diagnostic["backend"]] = _Skip(
            diagnostic,
            delay,
            _now() + delay if backoff else None,
            prepared if retryable else None,
        )

    async def _retry_skipped(self) -> None:
        """Re-attempt eligible skipped backends in the shared background task.

        Admissions keep the previous routes until every re-attempt in this
        pass settles; successful routes are installed in one step.
        """
        due = [
            (ident, prepared)
            for ident, skip in list(self._skipped.items())
            for eligible, prepared in [self._eligible(ident, skip)]
            if eligible
        ]
        if not due:
            return
        self._retrying.update(ident for ident, _ in due)
        admitted: dict[str, tuple[dict[str, Any], Any]] = {}
        try:
            for ident, prepared in due:
                backend = next(b for b in self._registered if b["id"] == ident)
                result = await self._admit(deepcopy(backend), reset=prepared)
                if result is not None:
                    admitted[ident] = result
        except BaseException:
            # Nothing is installed; admitted backends keep their skip records.
            for _, transport in admitted.values():
                await self._release(transport)
            raise
        finally:
            self._retrying.difference_update(ident for ident, _ in due)
        if not admitted:
            return
        current = {backend["id"]: backend for backend in self.config["hooks"]}
        routes, transports = [], {}
        for backend in self._registered:
            ident = backend["id"]
            if ident in admitted:
                routes.append(admitted[ident][0])
                transports[ident] = admitted[ident][1]
            elif ident in current:
                routes.append(current[ident])
                transports[ident] = self._transports[ident]
        # One synchronous swap: an admission sees the old or the new routes.
        self.config["hooks"], self._transports = routes, transports
        for ident in admitted:
            del self._skipped[ident]

    @property
    def configuration_diagnostics(self) -> list[dict[str, Any]]:
        """Detached, credential-free reasons for currently skipped backends.

        Each entry has `backend` and one `code` (`reason` repeats it):
        `configuration_unavailable`, `configuration_invalid`,
        `no_applicable_subscriptions` or `configuration_local_secret`. An
        authentication cause adds its typed `auth_error` code, its `recovery`
        and validated `required_scopes`. An entry is replaced by each
        re-attempt and removed when the backend is admitted.
        """
        return [
            deepcopy(self._skipped[backend["id"]].diagnostic)
            for backend in self._registered
            if backend["id"] in self._skipped
        ]

    async def _discover_configuration(
        self, backend, transport
    ) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        ident = str(uuid4())
        request = {
            "jsonrpc": "2.0",
            "id": ident,
            "method": "hooks/configuration",
            "params": {"protocolVersion": PROTOCOL_VERSION},
        }
        auth = None
        try:
            # One bounded initialization exchange, including transport/auth work.
            with anyio.fail_after(_CONFIGURATION_TIMEOUT_SECONDS):
                response = deepcopy(await transport.request(request))
                if isinstance(response, dict) and "error" in response:
                    # A correlated JSON-RPC error keeps its code; else malformed.
                    self.validator.validate("json-rpc-message", response)
                    if (
                        response.get("id") != ident
                        or "result" in response
                        or "method" in response
                    ):
                        raise ProtocolError("Invalid JSON-RPC error envelope")
                    raise BackendRPCError(response["error"]["code"])
                self.validator.validate("configuration-response", response)
                if response["id"] != ident:
                    raise ProtocolError("Configuration response correlation mismatch")
                configuration = response["result"]["configuration"]
                # A discovered reference would read a value the backend never held.
                # Skip the whole backend, never strip the reference and admit the rest.
                if any(
                    key in sub.get("upload", {}).get("auth", {})
                    for sub in configuration["subscriptions"]
                    for key in _LOCAL_SECRET_REFERENCES
                ):
                    code = "configuration_local_secret"
                    subscriptions = []
                else:
                    subscriptions = []
                    for subscription in configuration["subscriptions"]:
                        events = [
                            event
                            for event, declaration in self.capabilities.items()
                            if subscription["mode"] in declaration["modes"]
                            and any(
                                _matches(selector, event)
                                for selector in subscription["events"]
                            )
                        ]
                        if events:
                            resolved = deepcopy(subscription)
                            resolved["events"] = events
                            subscriptions.append(resolved)
                    code = "no_applicable_subscriptions"
            if subscriptions:
                return subscriptions, None
        except OperationCancelledError:
            raise
        except Exception as exc:
            # Cancellation is a BaseException and must propagate, never turn into skip.
            code = _configuration_failure(exc)
            auth = auth_failure(exc)
        return [], _skip_diagnostic(backend["id"], code, auth)

    async def wait_observations(self) -> list[dict[str, Any]]:
        """Drain retained observation errors; calls already own their deliveries."""
        observations = list(self._observations)
        for observation in observations:
            await observation["done"].wait()
        diagnostics = deepcopy(list(self._observation_diagnostics))
        self._observation_diagnostics.clear()
        return diagnostics

    @asynccontextmanager
    async def _operation(self):
        if self._closed:
            raise HooksClosedError("Hooks is closed")
        operation = {"scope": anyio.CancelScope(), "done": anyio.Event()}
        self._operations.append(operation)
        try:
            with operation["scope"]:
                yield
            if operation["scope"].cancel_called:
                raise HooksClosedError("Hooks closed during operation")
        finally:
            self._operations.remove(operation)
            operation["done"].set()

    async def aclose(self) -> None:
        """Cancel and join owned calls; borrowed transports/providers stay open."""
        with anyio.CancelScope(shield=True):
            self._closed = True
            async with self._close_lock:
                operations = list(self._operations)
                for operation in operations:
                    operation["scope"].cancel()
                for operation in operations:
                    await operation["done"].wait()
                for pending in self._pending:
                    pending._retire_content()
                tasks = list(self._tasks)
                for task in tasks:
                    task.scope.cancel()
                for task in tasks:
                    await task.done.wait()
                async with self._ready_lock:
                    for transport in self._owned:
                        await transport.aclose()
                    self._owned.clear()

    def begin(
        self,
        request: dict[str, Any],
        *,
        transport: Any = None,
        content: ContentContext | None = None,
        value_codecs: ValueCodecs | None = None,
    ) -> PendingInvocation:
        """Begin a canonical request; use an explicit transport for manual acquisition."""
        if self._closed:
            raise RuntimeError("Hooks is closed")
        if transport is None and not isinstance(self._injected, dict):
            transport = self._injected
        self.validator.validate("intercept-request", request)
        event = request["params"]["event"]
        self._check_occurrence(event, "intercept", request["params"]["capabilities"])
        self._lineage.accept(event)
        pending = PendingInvocation(
            request,
            self.validator,
            transport,
            content,
            owner=self,
            value_codecs=value_codecs,
        )
        self._pending.add(pending)
        return pending

    def _check_occurrence(
        self, event: dict[str, Any], mode: str, caps: dict[str, Any] | None = None
    ) -> None:
        if event["source"] != self.source:
            raise ProtocolError("Occurrence source conflicts with configured source")
        if not _json_equal(event["harness"], self._harness):
            raise ProtocolError("Occurrence harness conflicts with configured harness")
        declaration = self.capabilities.get(event["type"])
        if declaration is None or mode not in declaration["modes"]:
            raise ProtocolError("Occurrence event or delivery mode was not advertised")
        if caps is not None and not _narrows(caps, declaration["capabilities"]):
            raise ProtocolError(
                "Occurrence capabilities may only narrow advertised capabilities"
            )

    @_owned_operation
    async def exchange(
        self,
        request: dict[str, Any],
        *,
        transport: Any = None,
        backend_id: str | None = None,
        content: ContentContext | None = None,
        value_codecs: ValueCodecs | None = None,
    ) -> HookResult | None:
        """Exchange and settle a canonical request through the same lifecycle as dispatch."""
        await self._ensure_ready()
        if transport is None:
            if backend_id is None:
                if len(self._transports) != 1:
                    raise ValueError("backend_id is required with multiple backends")
                backend_id = next(iter(self._transports))
            transport = self._transports[backend_id]
        pending = self.begin(
            request, transport=transport, content=content, value_codecs=value_codecs
        )
        await pending.acquire()
        return (
            await pending.accept_content() if content is not None else pending.accept()
        )

    @_owned_operation
    async def notify(
        self,
        notification: dict[str, Any],
        *,
        transport: Any = None,
        backend_id: str | None = None,
    ) -> list[dict[str, Any]]:
        """Deliver an exact canonical notification, without any effect authority.

        Like dispatch observations, delivery is owned by this call.
        Receiver errors are diagnostics; malformed input/lineage fails before I/O.
        """
        await self._ensure_ready()
        note = deepcopy(notification)
        self.validator.validate("observe-notification", note)
        self._check_occurrence(note["params"]["event"], "observe")
        self._lineage.accept(note["params"]["event"])
        if transport is None:
            if backend_id is None:
                if len(self._transports) != 1:
                    raise ValueError("backend_id is required with multiple backends")
                backend_id = next(iter(self._transports))
            transport = self._transports[backend_id]
        result = HookResult(deepcopy(note["params"]["event"]), {})
        await self._notify(transport, note, result, backend_id or "injected")
        return deepcopy(result.diagnostics)

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: None = None,
        result_codec: None = None,
        provenance_codec: None = None,
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[object, object, object]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: Codec[InputT],
        result_codec: None = None,
        provenance_codec: None = None,
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[InputT, object, object]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: None = None,
        result_codec: Codec[ResultT],
        provenance_codec: None = None,
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[object, ResultT, object]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: Codec[InputT],
        result_codec: Codec[ResultT],
        provenance_codec: None = None,
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[InputT, ResultT, object]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: None = None,
        result_codec: None = None,
        provenance_codec: Codec[ProvenanceT],
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[object, object, ProvenanceT]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: Codec[InputT],
        result_codec: None = None,
        provenance_codec: Codec[ProvenanceT],
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[InputT, object, ProvenanceT]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: None = None,
        result_codec: Codec[ResultT],
        provenance_codec: Codec[ProvenanceT],
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[object, ResultT, ProvenanceT]: ...

    @overload
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: Codec[InputT],
        result_codec: Codec[ResultT],
        provenance_codec: Codec[ProvenanceT],
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[InputT, ResultT, ProvenanceT]: ...

    @_owned_operation
    async def dispatch(
        self,
        event_name: EventType,
        input: dict[str, Any],
        *,
        initial_state: dict[str, Any] | None = None,
        capabilities: dict[str, Any] | None = None,
        event_id: str | None = None,
        content: ContentContext | None = None,
        sources: ContentSources | None = None,
        original_request: dict[str, Any] | None = None,
        uploads: dict[str, Any] | None = None,
        input_codec: Codec[Any] | None = None,
        result_codec: Codec[Any] | None = None,
        provenance_codec: Codec[Any] | None = None,
        event_codecs: Mapping[tuple[str, ...], Codec[Any]] | None = None,
    ) -> HookResult[Any, Any, Any]:
        await self._ensure_ready()
        # This admission's routes: a later retry swap never changes them.
        routes, transports = self.config["hooks"], self._transports
        value_codecs = ValueCodecs(
            input_codec, result_codec, provenance_codec, event_codecs
        )
        if event_name not in self.capabilities:
            raise ProtocolError("Event was not advertised")
        declaration = self.capabilities[event_name]
        caps = deepcopy(declaration.get("capabilities", {"effects": []}))
        if capabilities is not None:
            if not _narrows(capabilities, caps):
                raise ProtocolError(
                    "Occurrence capabilities may only narrow advertised capabilities"
                )
            caps = deepcopy(capabilities)
        event = deepcopy(input.to_wire() if hasattr(input, "to_wire") else input)
        if not isinstance(event, dict):
            raise TypeError("Event input must be a canonical event payload object")
        if "harness" in event and not _json_equal(event["harness"], self._harness):
            raise ProtocolError("Occurrence harness conflicts with configured harness")
        from ._content import normalized_content_slots, normalized_values

        paths, _ = normalized_content_slots().get(event_name, ((), ()))
        for part in normalized_values(event, paths):
            if not isinstance(part, dict) or part.get("kind") != "text":
                continue
            if "id" not in part:
                if part.get("synthesized") is False:
                    raise ProtocolError(
                        "Missing text identity conflicts with synthesized=false"
                    )
                part.update(id=str(uuid4()), synthesized=True)
            part.setdefault("mediaType", "text/plain")
            part.setdefault("selection", "body")
        if event_name == "session.start":
            event["manifest"] = deepcopy(self._manifest)
        event.update(
            id=event_id if event_id is not None else event.get("id", str(uuid4())),
            source=self.source,
            harness=deepcopy(self._harness),
            type=event_name,
            time=event.get("time", datetime.now(timezone.utc).isoformat()),
        )
        if sources is not None:
            sources._remember(event)
        value_codecs._validate_event(event)
        state = deepcopy(
            initial_state
            if initial_state is not None
            else {"permission": "none", "candidate": None}
        )
        value_codecs._validate_candidate(state.get("candidate"))
        request = {
            "jsonrpc": "2.0",
            "id": event["id"],
            "method": "hooks/intercept",
            "params": {
                "protocolVersion": self.config["protocolVersion"],
                "event": event,
                "capabilities": caps,
                "state": state,
            },
        }
        empty = {
            "jsonrpc": "2.0",
            "id": event["id"],
            "result": {
                "protocolVersion": self.config["protocolVersion"],
                "effects": [],
            },
        }
        if "intercept" in declaration["modes"]:
            current = _apply_response(
                request,
                empty,
                self.validator,
                include_staged=True,
                validate_operation=value_codecs._validate_event,
                validate_candidate=value_codecs._validate_candidate,
            )
        else:
            self.validator.validate(
                "observe-notification",
                {
                    "jsonrpc": "2.0",
                    "method": "hooks/observe",
                    "params": {
                        "protocolVersion": self.config["protocolVersion"],
                        "event": event,
                    },
                },
            )
            current = {
                "decision": "allow",
                "input": deepcopy(event.get("tool", {}).get("input", {})),
                "messages": [],
            }
        self._lineage.accept(event)
        result = HookResult(deepcopy(current.get("event", event)), current)
        observers = []
        halted = state.get("permission") == "deny" or state.get("flow") == "stop"
        preupload_failures = {}
        preupload_spent = {}

        async def preupload(backend, index, subscription):
            context = (backend["id"], index)
            started = anyio.current_time()
            try:
                with anyio.fail_after(
                    None
                    if subscription.get("timeoutMs") is None
                    else subscription["timeoutMs"] / 1000
                ):
                    await self._project_delivery(
                        event,
                        subscription,
                        backend["id"],
                        sources,
                        uploads,
                        delivery_context=context,
                    )
            except Exception as exc:
                # Failure is settled only when this subscription is delivered.
                preupload_failures[context] = exc
            finally:
                preupload_spent[context] = anyio.current_time() - started

        if sources is not None:
            async with anyio.create_task_group() as group:
                for backend in routes:
                    for index, subscription in enumerate(backend["subscriptions"]):
                        if any(
                            _matches(pattern, event_name)
                            for pattern in subscription["events"]
                        ):
                            group.start_soon(preupload, backend, index, subscription)
        for backend in routes:
            transport = transports[backend["id"]]
            for subscription_index, subscription in enumerate(backend["subscriptions"]):
                if not any(_matches(s, event_name) for s in subscription["events"]):
                    continue
                # Filters are optional optimization hints. The host has not
                # supplied a recognized-kind taxonomy, so never infer one or
                # skip policy hooks for arbitrary future normalized kinds.
                if subscription["mode"] == "observe":
                    observers.append(
                        (backend, subscription_index, subscription, transport)
                    )
                    continue
                if halted:
                    # Uncalled subscriptions receive a one-way settled view,
                    # never an interception after the chain has stopped.
                    observers.append(
                        (backend, subscription_index, subscription, transport)
                    )
                    continue
                request["params"]["state"] = deepcopy(state)
                stage = "content"
                try:
                    delivery_context = (backend["id"], subscription_index)
                    remaining = max(
                        0,
                        subscription["timeoutMs"] / 1000
                        - preupload_spent.get(delivery_context, 0),
                    )
                    with anyio.fail_after(remaining):
                        if delivery_context in preupload_failures:
                            raise preupload_failures[delivery_context]
                        request["params"]["event"] = await self._project_delivery(
                            result.event,
                            subscription,
                            backend["id"],
                            sources,
                            uploads,
                            delivery_context=delivery_context,
                        )
                        stage = "delivery"
                        delivery_content = content
                        if (
                            delivery_content is None
                            and event_name == "user.elicitation.request"
                        ):
                            delivery_content = ContentContext(
                                bindings={"request": ("elicitation", "request")},
                                principal=backend["id"],
                            )
                        if (
                            delivery_content is None
                            and event_name == "user.elicitation.result"
                            and original_request is not None
                        ):
                            delivery_content = ContentContext(
                                bindings={"content": ("elicitation", "result")},
                                principal=backend["id"],
                                original_request=original_request,
                            )
                        accepted = await self.exchange(
                            request,
                            transport=transport,
                            content=delivery_content,
                            value_codecs=value_codecs,
                        )
                    if accepted is None:
                        raise OperationCancelledError(
                            "Invocation cancelled before acceptance"
                        )
                    # Transfer effective owners, not references to a byte store.
                    retired = set()
                    replaced_paths = []
                    for slot, owner in accepted.attachments._bindings.items():
                        if sources is not None and slot in sources.bindings:
                            previous_owner = sources.bindings[slot]
                            sources.bindings[slot] = owner
                            if previous_owner is not owner:
                                retired.add(previous_owner)
                                replaced_paths.append(sources._slots[slot][1])
                            kind, path = sources._slots[slot]
                            item = at(accepted.event, path)
                            if "body" in item:
                                import hashlib

                                data = owner._snapshot
                                sources._references[item["body"]["ref"]] = (
                                    len(data),
                                    hashlib.sha256(data).hexdigest(),
                                )
                        previous_result_owner = result.attachments._bindings.get(slot)
                        if (
                            previous_result_owner is not None
                            and previous_result_owner is not owner
                        ):
                            retired.add(previous_result_owner)
                        result.attachments._bindings[slot] = owner
                    accepted.attachments._bindings.clear()
                    retired.difference_update(result.attachments._bindings.values())
                    if sources is not None:
                        retired.difference_update(sources.bindings.values())
                    with anyio.CancelScope(shield=True):
                        for owner in retired:
                            await owner.aclose()
                    previous = result.event
                    result.event = merge_effective(
                        previous, request["params"]["event"], accepted.event
                    )
                    # Projection is not an edit. Apply explicit target writes to
                    # the host value so replace also substitutes an identical
                    # metadata view, while merge preserves hidden existing parts.
                    from .runtime import _modification_paths

                    paths = _modification_paths(previous)
                    effects = accepted._contextual_response.result.effects
                    written_paths = set()
                    for effect in effects:
                        if effect.type != "modify":
                            continue
                        path = paths.get(effect.target)
                        if path is None:
                            continue
                        value = deepcopy(effect.value)
                        if effect.operation == "merge":
                            before = at(result.event, path)
                            # merge_effective already includes admitted additions;
                            # replay against the original host target exactly once.
                            if path not in written_paths:
                                before = at(previous, path)
                            value = _merge_effect_value(effect, before)
                        put(result.event, path, value)
                        written_paths.add(path)
                    for path in replaced_paths:
                        put(result.event, path, deepcopy(at(accepted.event, path)))
                    if sources is not None:
                        retired_sources = sources._reconcile(result.event)
                        retired_sources.difference_update(
                            result.attachments._bindings.values()
                        )
                        with anyio.CancelScope(shield=True):
                            for source in retired_sources:
                                await source.aclose()
                    if not _json_equal(previous, result.event):
                        # Invalidate inherited state when a projected write changes
                        # the host value, but preserve fresh effects admitted by
                        # this response for the modified operation.
                        supplied = {effect.type for effect in effects}
                        if "return" not in supplied:
                            accepted._state["candidate"] = None
                            accepted._state.pop("result", None)
                        if (
                            accepted._state["permission"] == "allow"
                            and "allow" not in supplied
                        ):
                            accepted._state["permission"] = "none"
                            accepted._state["authorization"] = "pending"
                            accepted._state.pop("result", None)
                    accepted._state["event"] = deepcopy(result.event)
                    result.accepted_responses.extend(accepted.accepted_responses)
                    result._contextual_response = accepted._contextual_response
                    messages = result._state.get("messages", []) + accepted._state.get(
                        "messages", []
                    )
                    result._state = accepted._state
                    result._state["messages"] = messages
                    state = {
                        key: deepcopy(accepted._state[key])
                        for key in ("permission", "candidate")
                    }
                    for key, target in (
                        ("flow", "flow"),
                        ("continuationInstructions", "instructions"),
                        ("injections", "injections"),
                    ):
                        if key in result._state:
                            state[target] = deepcopy(result._state[key])
                    if "continuationRemaining" in result._state:
                        caps["flow"]["remainingContinuations"] = result._state[
                            "continuationRemaining"
                        ]
                    halted = (
                        result._state.get("decision") == "deny"
                        or result._state.get("flow") == "stop"
                    )
                except (OperationCancelledError, SettlementDecodeError):
                    raise
                except Exception as exc:
                    closed = (
                        subscription["failurePolicy"] == "fail-closed"
                        or subscription.get("scope") == "managed"
                        or subscription.get("disableable") is False
                    )
                    result.diagnostics.append(
                        delivery_diagnostic(
                            exc,
                            backend=backend["id"],
                            subscription=subscription_index,
                            mode="intercept",
                            stage=stage,
                            failure_policy=subscription["failurePolicy"],
                            synthetic_denial=closed,
                        )
                    )
                    if closed:
                        state["permission"] = "deny"
                        result._state["decision"] = "deny"
                        result._state["permission"] = "deny"
                        result._state["executed"] = False
                        result._state.pop("result", None)
                        result._state.pop("authorization", None)
                        halted = True
        result._value_codecs = value_codecs
        result._decode_settlement()
        for backend, subscription_index, subscription, transport in observers:
            await self._notify(
                transport,
                {
                    "jsonrpc": "2.0",
                    "method": "hooks/observe",
                    "params": {
                        "protocolVersion": self.config["protocolVersion"],
                        "event": result.event,
                    },
                },
                result,
                backend["id"],
                timeout_ms=subscription.get("timeoutMs"),
                subscription=subscription_index,
                selection=subscription,
                sources=sources,
                uploads=uploads,
                preparation_error=preupload_failures.get(
                    (backend["id"], subscription_index)
                ),
                preparation_spent=preupload_spent.get(
                    (backend["id"], subscription_index), 0
                ),
            )
        # The fixture evaluator uses a synthetic execution flag;
        # the public harness never executes the host operation.
        result._state.pop("executed", None)
        result._value_codecs = value_codecs
        return result

    async def _notify(
        self,
        transport: Any,
        note: dict[str, Any],
        result: HookResult,
        backend: str,
        *,
        timeout_ms: int | None = None,
        subscription: int | None = None,
        selection: dict[str, Any] | None = None,
        sources: ContentSources | None = None,
        uploads: dict[str, Any] | None = None,
        preparation_error: Exception | None = None,
        preparation_spent: float = 0,
    ) -> None:
        # No private task/runtime: host task groups own concurrency and budgets.
        await anyio.lowlevel.checkpoint()
        stage = "content" if selection is not None else "delivery"
        try:
            with anyio.fail_after(
                None
                if timeout_ms is None
                else max(0, timeout_ms / 1000 - preparation_spent)
            ):
                if preparation_error is not None:
                    raise preparation_error
                note = deepcopy(note)
                if selection is not None:
                    note["params"]["event"] = await self._project_delivery(
                        note["params"]["event"],
                        selection,
                        backend,
                        sources,
                        uploads,
                        delivery_context=(backend, subscription),
                    )
                stage = "delivery"
                self.validator.validate("observe-notification", note)
                await transport.notify(note)
        except OperationCancelledError:
            raise
        except Exception as exc:
            diagnostic = delivery_diagnostic(
                exc,
                backend=backend,
                subscription=subscription,
                mode="observe",
                stage=stage,
            )
            result.diagnostics.append(diagnostic)
            self._observation_diagnostics.append(diagnostic)

    async def _project_delivery(
        self, event, subscription, backend, sources, uploads, *, delivery_context=None
    ):
        if sources is None:
            return _project(
                event, subscription["content"], subscription.get("includeNative", False)
            )

        try:
            return await sources.project(
                event,
                subscription["content"],
                backend=backend,
                upload=uploads.get(backend) if uploads is not None else None,
                validator=self.validator,
                include_native=subscription.get("includeNative", False),
                delivery_context=delivery_context,
                upload_limiter=self._upload_limiter,
            )
        except OperationCancelledError:
            raise
        except TimeoutError:
            raise
        except Exception as exc:
            raise ContentPreparationError(
                "Selected content preparation failed", cause=exc
            ) from None
