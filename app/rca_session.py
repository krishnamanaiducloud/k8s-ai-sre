"""
rca_session.py — Unified session store for ALL platform features.

Single source of truth for:
  - RCA analysis messages
  - Signal correlation (metrics, logs, traces, synthetic)
  - Timeline events
  - Cross-signal memory

Design:
  - Pluggable backend interface (in-memory default, Redis/DB later)
  - Typed content (no Any)
  - Session context model with signals + correlations
  - Thread-safe for single-worker uvicorn (GIL)
  - Prepared for multi-worker via backend swap
"""

import uuid
import time
import abc
import logging
from typing import Dict, List, Optional
from enum import Enum

logger = logging.getLogger("rca_session")


# Enums


class MessageRole(str, Enum):
    USER = "user"
    ASSISTANT = "assistant"
    SYSTEM = "system"


class ContentType(str, Enum):
    DIAGNOSTICS = "diagnostics"
    RCA_RESULT = "rca_result"
    SIGNAL = "signal"
    TEXT = "text"


class SignalType(str, Enum):
    METRICS = "metrics"
    LOGS = "logs"
    TRACES = "traces"
    SYNTHETIC = "synthetic"
    EVENTS = "events"


# TypedData Structures


class Message:
    """Typed message — no Any fields."""

    __slots__ = ("message_id", "role", "content_type", "content", "structured", "ts", "edited")

    def __init__(self, role: MessageRole, content_type: ContentType, content: Dict, structured: Optional[Dict] = None):
        self.message_id: str = uuid.uuid4().hex[:12]
        self.role: MessageRole = role
        self.content_type: ContentType = content_type
        self.content: Dict = content  # Always a dict, never str/Any
        self.structured: Optional[Dict] = structured
        self.ts: float = time.time()
        self.edited: bool = False

    def to_dict(self) -> Dict:
        return {
            "message_id": self.message_id,
            "role": self.role.value,
            "content_type": self.content_type.value,
            "content": self.content,
            "structured": self.structured,
            "ts": self.ts,
            "edited": self.edited,
        }


class Signal:
    """A correlated signal from any observability source."""

    __slots__ = ("signal_id", "signal_type", "source", "data", "ts", "correlated_message_id")

    def __init__(self, signal_type: SignalType, source: str, data: Dict, correlated_message_id: Optional[str] = None):
        self.signal_id: str = uuid.uuid4().hex[:12]
        self.signal_type: SignalType = signal_type
        self.source: str = source
        self.data: Dict = data
        self.ts: float = time.time()
        self.correlated_message_id: Optional[str] = correlated_message_id

    def to_dict(self) -> Dict:
        return {
            "signal_id": self.signal_id,
            "signal_type": self.signal_type.value,
            "source": self.source,
            "data": self.data,
            "ts": self.ts,
            "correlated_message_id": self.correlated_message_id,
        }


class TimelineEvent:
    """A timestamped event in the session timeline."""

    __slots__ = ("event_id", "event_type", "description", "ts", "related_ids", "severity")

    def __init__(
        self, event_type: str, description: str, severity: str = "INFO", related_ids: Optional[List[str]] = None
    ):
        self.event_id: str = uuid.uuid4().hex[:12]
        self.event_type: str = event_type
        self.description: str = description
        self.ts: float = time.time()
        self.related_ids: List[str] = related_ids or []
        self.severity: str = severity

    def to_dict(self) -> Dict:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "description": self.description,
            "ts": self.ts,
            "related_ids": self.related_ids,
            "severity": self.severity,
        }


class SessionContext:
    """Complete session state — messages + signals + timeline + correlations."""

    def __init__(self):
        self.created_at: float = time.time()
        self.messages: List[Message] = []
        self.signals: List[Signal] = []
        self.timeline: List[TimelineEvent] = []
        self.correlations: Dict[str, List[str]] = {}
        # Cache: last RCA result for cross-signal enrichment
        self._last_rca: Optional[Dict] = None

    def to_dict(self) -> Dict:
        return {
            "created_at": self.created_at,
            "messages": [m.to_dict() for m in self.messages],
            "signals": [s.to_dict() for s in self.signals],
            "timeline": [t.to_dict() for t in self.timeline],
            "correlations": self.correlations,
        }


# BackendInterface (pluggable)


class SessionBackend(abc.ABC):
    """Abstract backend — swap in Redis/DB without changing API layer."""

    @abc.abstractmethod
    def create(self) -> str: ...

    @abc.abstractmethod
    def exists(self, session_id: str) -> bool: ...

    @abc.abstractmethod
    def get_context(self, session_id: str) -> SessionContext: ...

    @abc.abstractmethod
    def save_context(self, session_id: str, ctx: SessionContext) -> None: ...

    @abc.abstractmethod
    def delete(self, session_id: str) -> None: ...


class InMemoryBackend(SessionBackend):
    """In-process backend. Single worker only. Replace for K8s replicas > 1."""

    def __init__(self, max_sessions: int = 200, ttl_seconds: int = 7200):
        self._sessions: Dict[str, SessionContext] = {}
        self._max_sessions = max_sessions
        self._ttl = ttl_seconds

    def _evict_expired(self) -> None:
        now = time.time()
        expired = [sid for sid, ctx in self._sessions.items() if now - ctx.created_at > self._ttl]
        for sid in expired:
            del self._sessions[sid]

    def create(self) -> str:
        self._evict_expired()
        sid = uuid.uuid4().hex
        self._sessions[sid] = SessionContext()
        # Evict oldest if over capacity
        if len(self._sessions) > self._max_sessions:
            oldest = min(self._sessions, key=lambda k: self._sessions[k].created_at)
            del self._sessions[oldest]
            logger.warning("Evicted oldest session due to capacity limit")
        return sid

    def exists(self, session_id: str) -> bool:
        if session_id not in self._sessions:
            return False
        # Check TTL
        if time.time() - self._sessions[session_id].created_at > self._ttl:
            del self._sessions[session_id]
            return False
        return True

    def get_context(self, session_id: str) -> SessionContext:
        """
        Returns the live context object. For InMemoryBackend this is a direct
        reference — mutations are immediate. For Redis/DB backends, this would
        return a deserialized copy and require save_context() to persist.

        IMPORTANT: All mutations MUST go through SessionStore methods, not
        direct context manipulation, to ensure save_context() is called.
        """
        if session_id not in self._sessions:
            raise KeyError(f"Session {session_id} not found")
        return self._sessions[session_id]

    def save_context(self, session_id: str, ctx: SessionContext) -> None:
        self._sessions[session_id] = ctx

    def delete(self, session_id: str) -> None:
        self._sessions.pop(session_id, None)


# UnifiedStore API


class SessionStore:
    """
    Unified session store. All features use this — no parallel stores.

    Replaces both ChatHistory and the old rca_session _SessionStore.
    """

    def __init__(self, backend: Optional[SessionBackend] = None):
        self._backend = backend or InMemoryBackend()

    def create_session(self) -> str:
        return self._backend.create()

    def exists(self, session_id: str) -> bool:
        return self._backend.exists(session_id)

    def get_context(self, session_id: str) -> SessionContext:
        return self._backend.get_context(session_id)

    # Messages

    def add_message(
        self,
        session_id: str,
        role: MessageRole,
        content_type: ContentType,
        content: Dict,
        structured: Optional[Dict] = None,
    ) -> str:
        """Add a typed message. Returns message_id."""
        if not isinstance(content, dict):
            raise TypeError(f"content must be dict, got {type(content).__name__}")
        ctx = self._backend.get_context(session_id)
        msg = Message(role, content_type, content, structured)
        ctx.messages.append(msg)
        # Track last RCA result
        if content_type == ContentType.RCA_RESULT and structured:
            ctx._last_rca = structured
        self._backend.save_context(session_id, ctx)
        return msg.message_id

    def get_messages(self, session_id: str) -> List[Dict]:
        ctx = self._backend.get_context(session_id)
        return [m.to_dict() for m in ctx.messages]

    def edit_message(self, session_id: str, message_id: str, new_content: Dict) -> bool:
        """
        Replace content of a user message and TRUNCATE everything after it.
        Also cleans up orphaned correlations pointing to deleted messages.
        Returns True if found and edited.
        """
        if not isinstance(new_content, dict):
            raise TypeError(f"new_content must be dict, got {type(new_content).__name__}")
        ctx = self._backend.get_context(session_id)
        idx = None
        for i, m in enumerate(ctx.messages):
            if m.message_id == message_id:
                if m.role != MessageRole.USER:
                    return False
                idx = i
                break
        if idx is None:
            return False

        # Collect message IDs that will be deleted
        deleted_ids = {m.message_id for m in ctx.messages[idx + 1 :]}

        # Truncate messages
        ctx.messages[idx].content = new_content
        ctx.messages[idx].edited = True
        ctx.messages[idx].ts = time.time()
        del ctx.messages[idx + 1 :]

        # Clean orphaned correlations
        for mid in deleted_ids:
            ctx.correlations.pop(mid, None)
        # Remove signal references that pointed to deleted messages
        for sig in ctx.signals:
            if sig.correlated_message_id in deleted_ids:
                sig.correlated_message_id = None

        ctx._last_rca = None  # Invalidate cached RCA
        self._backend.save_context(session_id, ctx)
        return True

    # Signals

    def add_signal(
        self,
        session_id: str,
        signal_type: SignalType,
        source: str,
        data: Dict,
        correlated_message_id: Optional[str] = None,
    ) -> str:
        """Record an observability signal. Returns signal_id."""
        if not isinstance(data, dict):
            raise TypeError(f"signal data must be dict, got {type(data).__name__}")
        ctx = self._backend.get_context(session_id)
        sig = Signal(signal_type, source, data, correlated_message_id)
        ctx.signals.append(sig)
        # Auto-correlate with last RCA if present
        if correlated_message_id and correlated_message_id not in ctx.correlations:
            ctx.correlations[correlated_message_id] = []
        if correlated_message_id:
            ctx.correlations[correlated_message_id].append(sig.signal_id)
        self._backend.save_context(session_id, ctx)
        return sig.signal_id

    def get_signals(self, session_id: str, signal_type: Optional[SignalType] = None) -> List[Dict]:
        ctx = self._backend.get_context(session_id)
        signals = ctx.signals
        if signal_type:
            signals = [s for s in signals if s.signal_type == signal_type]
        return [s.to_dict() for s in signals]

    # Timeline

    def add_timeline_event(
        self,
        session_id: str,
        event_type: str,
        description: str,
        severity: str = "INFO",
        related_ids: Optional[List[str]] = None,
    ) -> str:
        """Add a timeline event. Returns event_id."""
        ctx = self._backend.get_context(session_id)
        evt = TimelineEvent(event_type, description, severity, related_ids)
        ctx.timeline.append(evt)
        self._backend.save_context(session_id, ctx)
        return evt.event_id

    def get_timeline(self, session_id: str) -> List[Dict]:
        ctx = self._backend.get_context(session_id)
        return [t.to_dict() for t in ctx.timeline]

    # Correlations

    def get_correlations(self, session_id: str) -> Dict[str, List[str]]:
        ctx = self._backend.get_context(session_id)
        return dict(ctx.correlations)

    def get_last_rca(self, session_id: str) -> Optional[Dict]:
        """Get the last RCA result for cross-signal enrichment."""
        ctx = self._backend.get_context(session_id)
        return ctx._last_rca

    # ContextSummary (for LLM prompt enrichment)

    def build_context_block(self, session_id: str, n: int = 3) -> str:
        """
        Build a context block from the last N exchanges.
        Replaces ChatHistory.build_context_block().
        """
        ctx = self._backend.get_context(session_id)
        if not ctx.messages:
            return ""
        recent = ctx.messages[-n * 2 :]  # Last N pairs
        lines = ["[Previous conversation context]"]
        for m in recent:
            role = m.role.value.upper()
            if m.content_type == ContentType.DIAGNOSTICS:
                keys = list(m.content.get("diagnostics", {}).keys())
                lines.append(f"{role}: [diagnostics: {', '.join(keys)}]")
            elif m.content_type == ContentType.RCA_RESULT:
                summary = (m.structured or {}).get("summary", "")
                lines.append(f"{role}: {summary}")
            else:
                text = m.content.get("text", "")
                lines.append(f"{role}: {text[:200]}")
        return "\n".join(lines)


# Singleton

_store: Optional[SessionStore] = None


def get_store() -> SessionStore:
    global _store
    if _store is None:
        _store = SessionStore()
    return _store


def set_backend(backend: SessionBackend) -> None:
    """Swap backend at startup. Call before any requests."""
    global _store
    _store = SessionStore(backend)
