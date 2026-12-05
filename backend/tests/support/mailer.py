"""A mailer that records messages in memory (plan Section 5.3, Email verification tests)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from app.modules.auth.mailer import EmailMessage

_LINK = re.compile(r"https?://\S+")


@dataclass
class RecordingMailer:
    messages: list[EmailMessage] = field(default_factory=list)
    fail: bool = False

    def send(self, message: EmailMessage) -> None:
        if self.fail:
            raise RuntimeError("simulated delivery failure")
        self.messages.append(message)

    @property
    def last(self) -> EmailMessage:
        assert self.messages, "no message was sent"
        return self.messages[-1]

    def last_link(self) -> str:
        match = _LINK.search(self.last.body)
        assert match is not None, "the message contains no link"
        return match.group(0)

    def last_token(self) -> str:
        return parse_qs(urlsplit(self.last_link()).query)["token"][0]

    def tokens(self) -> list[str]:
        return [parse_qs(urlsplit(link).query)["token"][0] for link in (self._link(m) for m in self.messages)]

    @staticmethod
    def _link(message: EmailMessage) -> str:
        match = _LINK.search(message.body)
        assert match is not None
        return match.group(0)
