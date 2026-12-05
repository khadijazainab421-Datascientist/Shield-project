"""Pydantic building blocks shared by every API module."""

from __future__ import annotations

from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, StringConstraints

# Display names: surrounding whitespace is removed before the length is checked,
# so a name made of spaces is refused. Passwords are never stripped.
DisplayName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]

# Organization slugs. The pattern is the `organizations.slug` check constraint.
# Input is trimmed and lower-cased before the pattern is applied, so `Acme-Corp`
# is accepted as `acme-corp` (pydantic applies `pattern` before `to_lower`).
Slug = Annotated[
    str,
    BeforeValidator(lambda value: value.strip().lower() if isinstance(value, str) else value),
    StringConstraints(pattern=r"^[a-z0-9](?:[a-z0-9-]{0,98}[a-z0-9])?$"),
]


class StrictModel(BaseModel):
    """Request body that refuses unknown fields."""

    model_config = ConfigDict(extra="forbid")


class MessageOut(BaseModel):
    message: str
