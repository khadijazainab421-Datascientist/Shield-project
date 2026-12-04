"""Let a transaction read the caller's own membership rows.

Sign-in verifies the password first and only then looks for the user's
organization, so the tenant context does not exist yet when the membership row
has to be read. This policy makes exactly that one read possible: the
application role may select the membership rows of the user named by the
transaction-local setting `app.current_user_id`, and nothing else. Writes still
require the tenant context, and every other tenant table is unchanged.

Revision ID: 0002_membership_self_lookup
Revises: 0001_initial_schema
Create Date: 2026-12-04
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0002_membership_self_lookup"
down_revision: str | None = "0001_initial_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.execute(
        """
        CREATE POLICY membership_self_lookup ON organization_members
            FOR SELECT
            USING (user_id = nullif(current_setting('app.current_user_id', true), '')::uuid);
        """
    )


def downgrade() -> None:
    op.execute("DROP POLICY IF EXISTS membership_self_lookup ON organization_members")
