"""Reconciliation bookkeeping on dispatched effects (spec v1.3.0 §20 item 6).

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-11

PR-B of the v1.3.0 unknown-outcome conformance work. Adds the columns the
reconciliation state machine needs: the exactly-once owner-notification
stamp, who reconciled the outcome and when, the provider-check evidence
they relied on, and the last confirmed state carried in the owner
notification. No new table; notifications are integration-outbox rows
plus the notified-at stamp. The implementation does not yet claim spec
v1.3.0 conformance (terminal account and fixture surface are PR-C).
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "dispatched_effects",
        sa.Column("owner_notified_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "dispatched_effects",
        sa.Column("reconciled_by", sa.String(256), nullable=True),
    )
    op.add_column(
        "dispatched_effects",
        sa.Column("reconciled_at", sa.DateTime(timezone=True), nullable=True),
    )
    op.add_column(
        "dispatched_effects",
        sa.Column("reconciliation_evidence", sa.JSON(), nullable=True),
    )
    op.add_column(
        "dispatched_effects",
        sa.Column("last_confirmed_state", sa.String(64), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("dispatched_effects", "last_confirmed_state")
    op.drop_column("dispatched_effects", "reconciliation_evidence")
    op.drop_column("dispatched_effects", "reconciled_at")
    op.drop_column("dispatched_effects", "reconciled_by")
    op.drop_column("dispatched_effects", "owner_notified_at")
