"""Нормализованные события аутентификации и отдельная разметка."""

from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from typing import Literal, get_args

Platform = Literal["linux", "windows"]
Outcome = Literal["success", "failure"]


def _as_utc(value: datetime) -> datetime:
    if not isinstance(value, datetime):
        raise ValueError("Поле timestamp должно содержать объект datetime.")
    if value.utcoffset() is None:
        raise ValueError("Поле timestamp должно содержать часовой пояс.")
    return value.astimezone(UTC)


def utc_timestamp(value: datetime) -> str:
    """Сериализовать временную метку с явным указанием UTC."""
    return _as_utc(value).isoformat().replace("+00:00", "Z")


@dataclass(frozen=True, slots=True)
class AuthEvent:
    event_id: str
    timestamp: datetime
    platform: Platform
    service: str
    hostname: str
    source_ip: str | None = field(default=None, kw_only=True)
    username: str
    outcome: Outcome
    original_event_id: int | str | None = None
    logon_type: int | None = None

    def __post_init__(self) -> None:
        if self.platform not in get_args(Platform):
            raise ValueError("Поле platform допускает только linux или windows.")
        if self.outcome not in get_args(Outcome):
            raise ValueError("Поле outcome допускает только success или failure.")
        object.__setattr__(self, "timestamp", _as_utc(self.timestamp))

    def to_dict(self) -> dict:
        record = {name: value for name, value in asdict(self).items() if value is not None}
        record["timestamp"] = utc_timestamp(self.timestamp)
        return record


@dataclass(frozen=True, slots=True)
class EventLabel:
    event_id: str
    is_attack: bool
    scenario: str | None = None
    attack_id: str | None = None
    mitre_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        record = asdict(self)
        record["mitre_ids"] = list(self.mitre_ids)
        return record
