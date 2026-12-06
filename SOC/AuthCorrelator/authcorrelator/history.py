"""Локальный профиль успешных входов для известной учётной записи."""

from authcorrelator.models import AuthEvent
from authcorrelator.sigma import ProfileSettings, SCOPE
from authcorrelator.windows import EventWindow, Evidence, Key

PROFILE_FIELDS = (*SCOPE, "username")


class UserHistory:
    def __init__(self, settings: ProfileSettings):
        self.settings = settings
        self.window = EventWindow(settings.retention)

    def observe(self, event: AuthEvent, key: Key, source: str) -> tuple[str, ...]:
        bucket = self.window.groups.get(key)
        matches = ()
        if (bucket is not None and source not in bucket.values
                and event.timestamp - bucket.events[0].timestamp >= self.settings.warmup):
            matches = (bucket.events[-1].event_id, event.event_id)
        self.window.add(key, Evidence(event.timestamp, event.event_id, source))
        return matches
