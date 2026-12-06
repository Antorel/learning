"""Ограниченное временем состояние по группам."""

from collections import Counter, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

Key = tuple[str | int, ...]


@dataclass(frozen=True, slots=True)
class Evidence:
    timestamp: datetime
    event_id: str
    value: str | int | None = None


@dataclass(slots=True)
class Bucket:
    events: deque[Evidence] = field(default_factory=deque)
    values: Counter = field(default_factory=Counter)


class EventWindow:
    def __init__(self, span: timedelta):
        self.span = span
        self.groups: dict[Key, Bucket] = {}
        self.pending: deque[tuple[Key, Evidence]] = deque()

    def expire(self, now: datetime) -> None:
        while self.pending and now - self.pending[0][1].timestamp > self.span:
            key, event = self.pending.popleft()
            bucket = self.groups[key]
            bucket.events.popleft()
            if event.value is not None:
                bucket.values[event.value] -= 1
                if not bucket.values[event.value]:
                    del bucket.values[event.value]
            if not bucket.events:
                del self.groups[key]

    def add(self, key: Key, evidence: Evidence) -> Bucket:
        bucket = self.groups.get(key)
        if bucket is None:
            bucket = self.groups[key] = Bucket()
        bucket.events.append(evidence)
        if evidence.value is not None:
            bucket.values[evidence.value] += 1
        self.pending.append((key, evidence))
        return bucket
