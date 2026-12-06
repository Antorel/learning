"""Потоковая корреляция локальных событий аутентификации."""

from collections import OrderedDict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from itertools import islice
from uuid import NAMESPACE_URL, uuid5

from authcorrelator.history import PROFILE_FIELDS, UserHistory
from authcorrelator.models import AuthEvent, utc_timestamp
from authcorrelator.sigma import Correlation, Rule, Rules
from authcorrelator.windows import EventWindow, Evidence, Key


class OutOfOrderError(ValueError):
    """Следующая временная метка меньше предыдущей."""


@dataclass(frozen=True, slots=True)
class Alert:
    alert_id: str
    rule_id: str
    rule_name: str
    timestamp: datetime
    severity: str
    mitre_ids: tuple[str, ...]
    matched_event_ids: tuple[str, ...]
    correlation_key: dict[str, str | int]
    description: str

    def to_dict(self) -> dict:
        result = asdict(self)
        result["timestamp"] = utc_timestamp(self.timestamp)
        result["mitre_ids"] = list(self.mitre_ids)
        result["matched_event_ids"] = list(self.matched_event_ids)
        return result


def _expire(entries: OrderedDict, now: datetime, span: timedelta) -> None:
    while entries and now - next(iter(entries.values())) > span:
        entries.popitem(last=False)


def _field_value(event: AuthEvent, field: str) -> str | int | None:
    value = getattr(event, field)
    if isinstance(value, str):
        text = value.strip()
        if not text or field == "source_ip" and text == "-":
            return None
    return value


def _key(event: AuthEvent, fields: tuple[str, ...]) -> Key | None:
    values = tuple(_field_value(event, field) for field in fields)
    return None if None in values else values


def _event_ids(entries, minimum: int, span: timedelta) -> tuple[str, ...]:
    # Поиск последней группы, которая сама помещается в окно вложенного event_count.
    if len(entries) < minimum:
        return ()
    group: deque[Evidence] = deque(maxlen=minimum)
    for entry in reversed(entries):
        group.append(entry)
        if len(group) == minimum and group[0].timestamp - entry.timestamp <= span:
            return tuple(item.event_id for item in reversed(group))
    return ()


class CorrelationEngine:
    def __init__(self, rules: Rules, *, cooldown: timedelta = timedelta(minutes=1)):
        if cooldown < timedelta():
            raise ValueError("Интервал подавления должен быть неотрицательным.")
        self.rules = rules
        self.cooldown = cooldown
        self.last_timestamp: datetime | None = None
        self.seen: OrderedDict[str, datetime] = OrderedDict()
        self.emitted: OrderedDict[tuple[str, Key], datetime] = OrderedDict()
        self.windows = {
            rule_id: EventWindow(rules.correlations[rule_id].window)
            for rule_id in rules.roots if rule_id in rules.correlations
        }
        self.histories = {
            rule_id: UserHistory(detection.profile)
            for rule_id, detection in rules.detections.items() if detection.profile is not None
        }
        self.dedup_span = max(
            timedelta(minutes=1), cooldown,
            *(window.span for window in self.windows.values()),
        )

    def process(self, event: AuthEvent) -> list[Alert]:
        now = event.timestamp
        if self.last_timestamp is not None and now < self.last_timestamp:
            raise OutOfOrderError("События должны поступать в неубывающем порядке UTC.")
        self.last_timestamp = now
        _expire(self.seen, now, self.dedup_span)
        _expire(self.emitted, now, self.cooldown)
        for window in self.windows.values():
            window.expire(now)
        for history in self.histories.values():
            history.window.expire(now)
        if event.event_id in self.seen:
            return []
        self.seen[event.event_id] = now

        matches = frozenset(
            rule_id for rule_id, detection in self.rules.detections.items() if detection.matches(event)
        )
        alerts = []
        for rule_id in self.rules.roots:
            if rule_id in self.windows:
                correlation = self.rules.correlations[rule_id]
                rule, fields = correlation.rule, correlation.group_by
                key = _key(event, fields)
                if key is None:
                    continue
                evidence = self._correlate(correlation, self.windows[rule_id], key, event, matches)
            elif rule_id in matches:
                rule = self.rules.detections[rule_id].rule
                fields = PROFILE_FIELDS
                key = _key(event, fields)
                if key is None:
                    continue
                if rule_id in self.histories:
                    source = _field_value(event, "source_ip")
                    if source is None:
                        continue
                    evidence = self.histories[rule_id].observe(event, key, source)
                    fields, key = (*fields, "source_ip"), (*key, source)
                else:
                    evidence = (event.event_id,)
            else:
                continue
            if evidence:
                alert = self._emit(rule, fields, key, event, evidence)
                if alert is not None:
                    alerts.append(alert)
        return alerts

    def _correlate(
        self, rule: Correlation, window: EventWindow, key: Key,
        event: AuthEvent, matches: frozenset[str],
    ) -> tuple[str, ...]:
        if rule.kind == "temporal_ordered":
            first_id, last_id = rule.references
            first = self.rules.correlations.get(first_id)
            references = first.references if first else (first_id,)
            evidence = ()
            if last_id in matches and (bucket := window.groups.get(key)):
                before = _event_ids(bucket.events, first.minimum if first else 1,
                                    first.window if first else rule.window)
                if before:
                    evidence = (*before, event.event_id)
            if matches.intersection(references):
                window.add(key, Evidence(event.timestamp, event.event_id))
            return evidence

        if not matches.intersection(rule.references):
            return ()
        value = _field_value(event, rule.value_field) if rule.value_field is not None else None
        if rule.value_field is not None and value is None:
            return ()
        bucket = window.add(key, Evidence(event.timestamp, event.event_id, value))
        if rule.kind == "event_count":
            if len(bucket.events) >= rule.minimum:
                newest = islice(reversed(bucket.events), rule.minimum)
                return tuple(reversed([item.event_id for item in newest]))
        elif len(bucket.values) >= rule.minimum:
            distinct = {}
            for item in reversed(bucket.events):
                distinct.setdefault(item.value, item.event_id)
                if len(distinct) == rule.minimum:
                    return tuple(reversed(tuple(distinct.values())))
        return ()

    def _emit(
        self, rule: Rule, fields: tuple[str, ...], key: Key,
        event: AuthEvent, evidence: tuple[str, ...],
    ) -> Alert | None:
        scoped = (rule.id, key)
        previous = self.emitted.get(scoped)
        if previous is not None and event.timestamp - previous < self.cooldown:
            return None
        if self.cooldown:
            self.emitted.pop(scoped, None)
            self.emitted[scoped] = event.timestamp
        alert_id = str(uuid5(NAMESPACE_URL, f"authcorrelator/alert/v1/{rule.id}/{event.event_id}"))
        return Alert(alert_id, rule.id, rule.name, event.timestamp, rule.severity, rule.mitre_ids,
                     evidence, dict(zip(fields, key, strict=True)), rule.description)
