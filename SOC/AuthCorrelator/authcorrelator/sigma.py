"""Загрузка поддерживаемого подмножества правил Sigma."""

import re
from dataclasses import dataclass, replace
from datetime import timedelta
from pathlib import Path
from uuid import UUID

import yaml

from authcorrelator.models import AuthEvent

SCOPE = ("hostname", "platform", "service")
FIELDS = {*SCOPE, "username", "source_ip", "outcome", "original_event_id", "logon_type"}
METADATA = {"id", "name", "title", "description", "level", "tags", "status", "taxonomy"}


class RuleError(ValueError):
    """Правило содержит ошибку или неподдерживаемую конструкцию."""


class RuleLoader(yaml.SafeLoader):
    def construct_mapping(self, node, deep=False):
        mapping = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, str) or key in mapping:
                raise RuleError("Ключи YAML должны быть уникальными строками.")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    name: str
    title: str
    description: str
    severity: str
    mitre_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ProfileSettings:
    warmup: timedelta
    retention: timedelta


@dataclass(frozen=True, slots=True)
class Detection:
    rule: Rule
    selection: dict[str, frozenset[str | int]]
    profile: ProfileSettings | None = None

    def matches(self, event: AuthEvent) -> bool:
        for field, allowed in self.selection.items():
            value = getattr(event, field)
            if isinstance(value, str):
                value = value.casefold()
            if value not in allowed:
                return False
        return True


@dataclass(frozen=True, slots=True)
class Correlation:
    rule: Rule
    kind: str
    references: tuple[str, ...]
    group_by: tuple[str, ...]
    window: timedelta
    minimum: int = 1
    value_field: str | None = None


@dataclass(frozen=True, slots=True)
class Rules:
    detections: dict[str, Detection]
    correlations: dict[str, Correlation]
    roots: tuple[str, ...]


def _mapping(value, where: str, allowed: set[str]) -> dict:
    if not isinstance(value, dict):
        raise RuleError(f"{where}: ожидается отображение.")
    unknown = value.keys() - allowed
    if unknown:
        raise RuleError(f"{where}: неподдерживаемые поля {', '.join(sorted(unknown))}.")
    return value


def _text(value, where: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise RuleError(f"{where}: ожидается непустая строка.")
    return value


def _list(value, where: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise RuleError(f"{where}: ожидается непустой список строк.")
    return tuple(_text(item, where) for item in value)


def _duration(value, where: str) -> timedelta:
    match = re.fullmatch(r"([1-9][0-9]{0,7})([smhd])", value) if isinstance(value, str) else None
    if not match:
        raise RuleError(f"{where}: укажите положительную длительность, например 5m.")
    return timedelta(seconds=int(match[1]) * {"s": 1, "m": 60, "h": 3600, "d": 86400}[match[2]])


def _metadata(data: dict) -> Rule:
    raw_id = _text(data.get("id"), "id")
    try:
        rule_id = str(UUID(raw_id))
    except ValueError as error:
        raise RuleError("id: ожидается UUID.") from error
    name = _text(data.get("name", rule_id), "name")
    title = _text(data.get("title"), "title")
    severity = data.get("level", "medium")
    if severity not in ("informational", "low", "medium", "high", "critical"):
        raise RuleError("level: неподдерживаемый уровень важности.")
    if data.get("taxonomy", "authcorrelator") != "authcorrelator":
        raise RuleError("taxonomy: поддерживается только схема authcorrelator.")
    tags = _list(data["tags"], "tags") if "tags" in data else ()
    mitre = []
    for tag in tags:
        technique = re.fullmatch(r"attack\.(t[0-9]{4}(?:\.[0-9]{3})?)", tag)
        if technique:
            mitre.append(technique[1].upper())
        elif not re.fullmatch(r"attack\.[a-z]+(?:_[a-z]+)*", tag):
            raise RuleError(f"tags: неподдерживаемый тег {tag}.")
    return Rule(rule_id, name, title, _text(data.get("description", title), "description"),
                severity, tuple(dict.fromkeys(mitre)))


def _detection(data: dict, rule: Rule) -> Detection:
    logsource = _mapping(data.get("logsource"), "logsource", {"category", "product", "service"})
    if not logsource or logsource.get("category", "authentication") != "authentication":
        raise RuleError("logsource: поддерживается категория authentication.")
    filters = {}
    sources = {
        "product": ("platform", {"linux": "linux", "windows": "windows"}),
        "service": ("service", {"sshd": "sshd", "security": "windows_security"}),
    }
    for attribute, (field, supported) in sources.items():
        if attribute in logsource:
            source = _text(logsource[attribute], f"logsource.{attribute}")
            if source not in supported:
                raise RuleError(f"logsource.{attribute}: неподдерживаемое значение {source}.")
            filters[field] = frozenset({supported[source]})

    detection = data.get("detection")
    if not isinstance(detection, dict) or len(detection) != 2:
        raise RuleError("detection: поддерживается ровно один именованный блок и condition.")
    selector = _text(detection.get("condition"), "detection.condition")
    if not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", selector) or selector == "condition":
        raise RuleError("detection.condition: укажите имя единственного блока без операторов.")
    selection = _mapping(detection.get(selector), f"detection.{selector}", FIELDS)
    if not selection:
        raise RuleError("detection: блок условий пуст.")
    for field, values in selection.items():
        if not isinstance(values, list):
            values = [values]
        if not values or any(
            type(value) not in (str, int) or isinstance(value, str)
            and (not value or any(char in value for char in "*?\\"))
            for value in values
        ):
            raise RuleError(f"detection.{field}: допускаются литералы строк и целых чисел.")
        allowed = frozenset(value.casefold() if isinstance(value, str) else value for value in values)
        if field in filters:
            allowed = allowed & filters[field]
            if not allowed:
                raise RuleError(f"detection.{field}: конфликт с logsource.")
        filters[field] = allowed

    profile = None
    if "x-authcorrelator-profile" in data:
        config = _mapping(data["x-authcorrelator-profile"], "профиль", {"warmup", "retention"})
        warmup = _duration(config.get("warmup"), "профиль.warmup")
        retention = _duration(config.get("retention"), "профиль.retention")
        if warmup >= retention or filters.get("outcome") != {"success"}:
            raise RuleError("Профиль требует outcome: success и warmup меньше retention.")
        profile = ProfileSettings(warmup, retention)
    return Detection(rule, filters, profile)


def _correlation(data: dict, rule: Rule) -> Correlation:
    config = _mapping(data.get("correlation"), "correlation",
                      {"type", "rules", "group-by", "timespan", "condition"})
    kind = config.get("type")
    if kind not in ("event_count", "value_count", "temporal_ordered"):
        raise RuleError("correlation.type: неподдерживаемый тип корреляции.")
    references = _list(config.get("rules"), "correlation.rules")
    fields = _list(config.get("group-by"), "correlation.group-by")
    if len(set(fields)) != len(fields) or not set(SCOPE) <= set(fields) <= FIELDS:
        raise RuleError("group-by: нужны уникальные поля, включая hostname, platform и service.")
    window = _duration(config.get("timespan"), "correlation.timespan")
    if kind == "temporal_ordered":
        if len(references) != 2 or "condition" in config:
            raise RuleError("temporal_ordered: нужны ровно два этапа без condition.")
        return Correlation(rule, kind, references, fields, window)

    allowed = {"gte", "gt", "field"} if kind == "value_count" else {"gte", "gt"}
    condition = _mapping(config.get("condition"), "correlation.condition", allowed)
    operators = condition.keys() & {"gte", "gt"}
    if len(operators) != 1:
        raise RuleError("condition: укажите один порог gte или gt.")
    operator = operators.pop()
    threshold = condition[operator]
    if type(threshold) is not int or threshold < (1 if operator == "gte" else 0):
        raise RuleError("condition: порог должен задавать положительное число совпадений.")
    field = None
    if kind == "value_count":
        field = _text(condition.get("field"), "condition.field")
        if field not in FIELDS:
            raise RuleError(f"condition.field: неизвестное поле {field}.")
    return Correlation(rule, kind, references, fields, window, threshold + (operator == "gt"), field)


def load_rules(directory: Path) -> Rules:
    detections = {}
    correlations = {}
    aliases = {}
    locations = {}
    files = sorted([*directory.glob("*.yml"), *directory.glob("*.yaml")])
    if not files:
        raise RuleError(f"В каталоге {directory} отсутствуют файлы правил YAML.")
    for path in files:
        location = str(path)
        try:
            for number, data in enumerate(yaml.load_all(path.read_text(encoding="utf-8-sig"),
                                                        Loader=RuleLoader), 1):
                location = f"{path}, документ {number}"
                if isinstance(data, dict) and "correlation" in data:
                    rule = _metadata(_mapping(data, location, METADATA | {"correlation"}))
                    correlations[rule.id] = _correlation(data, rule)
                else:
                    rule = _metadata(_mapping(data, location, METADATA | {
                        "logsource", "detection", "x-authcorrelator-profile",
                    }))
                    detections[rule.id] = _detection(data, rule)
                for alias in dict.fromkeys((rule.id, rule.name)):
                    if alias in aliases:
                        raise RuleError(f"Повторное имя или UUID правила {alias}.")
                    aliases[alias] = rule.id
                locations[rule.id] = location
        except (RuleError, yaml.YAMLError, UnicodeError) as error:
            raise RuleError(f"{location}: {error}") from error
    if not locations:
        raise RuleError("Файлы правил пусты.")

    referenced = set()
    for rule_id, correlation in correlations.items():
        try:
            ids = tuple(aliases[name] for name in correlation.references)
        except KeyError as error:
            raise RuleError(f"{locations[rule_id]}: неизвестное правило {error.args[0]}.") from error
        correlations[rule_id] = replace(correlation, references=ids)
        referenced.update(ids)
    for rule_id, correlation in correlations.items():
        ids = correlation.references
        base = all(ref in detections and detections[ref].profile is None for ref in ids)
        if correlation.kind == "temporal_ordered" and not base:
            first = correlations.get(ids[0])
            base = (first is not None and first.kind == "event_count"
                    and set(first.group_by) == set(correlation.group_by)
                    and ids[1] in detections and detections[ids[1]].profile is None)
        if not base:
            raise RuleError(f"{locations[rule_id]}: неподдерживаемая цепочка ссылок.")
    return Rules(detections, correlations, tuple(rule_id for rule_id in locations if rule_id not in referenced))
