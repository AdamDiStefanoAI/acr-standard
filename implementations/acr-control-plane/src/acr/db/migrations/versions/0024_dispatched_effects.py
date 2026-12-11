"""Dispatched effects: durable pre-dispatch records (spec v1.3.0 P2 item 8).

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-10

PR-A of the v1.3.0 unknown-outcome conformance work. An enforced
allow/modify now creates a durable pre-dispatch record — operation ID
(server-minted), tool, argument digest, authorizing decision, correlation
ID — inside the §18 decision-recording transaction, before the evaluate
response returns. A later evaluate presenting that operation ID is a
redispatch attempt and is denied at the dispatch gate from the recorded
state.

The table carries the full reconciliation shape (state, outcome, owner,
deadline, reservation) so PR-B's state machine needs no second migration;
PR-A only ever writes state='dispatched' with outcome NULL. The
implementation does not yet claim spec v1.3.0 conformance.
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0024"
down_revision = "0023"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "dispatched_effects",
        sa.Column("operation_id", sa.String(64), nullable=False),
        sa.Column("correlation_id", sa.String(64), nullable=False),
        sa.Column("agent_id", sa.String(128), nullable=False),
        sa.Column("tool_name", sa.String(128), nullable=False),
        sa.Column("argument_digest", sa.String(64), nullable=False),
        sa.Column("decision", sa.String(16), nullable=False),
        sa.Column("state", sa.String(32), nullable=False, server_default="dispatched"),
        sa.Column("outcome", sa.String(32), nullable=True),
        sa.Column("terminal_outcome", sa.String(32), nullable=True),
        sa.Column("approval_request_id", sa.String(64), nullable=True),
        sa.Column(
            "reconciliation_owner",
            sa.String(128),
            nullable=False,
            server_default="platform-admin",
        ),
        sa.Column("reconciliation_deadline", sa.DateTime(timezone=True), nullable=True),
        sa.Column("reservation_held", sa.Boolean(), nullable=False, server_default=sa.false()),
        sa.Column("reservation_amount_usd", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "state IN ('dispatched', 'waiting_for_reconciliation', 'terminal')",
            name="ck_dispatched_effects_state",
        ),
        sa.CheckConstraint(
            "outcome IS NULL OR outcome IN "
            "('completed', 'cancelled_before_dispatch', 'dispatched_unknown')",
            name="ck_dispatched_effects_outcome",
        ),
        sa.CheckConstraint(
            "decision IN ('allow', 'modify')",
            name="ck_dispatched_effects_decision",
        ),
        sa.PrimaryKeyConstraint("operation_id"),
    )
    op.create_index(
        "ix_dispatched_effects_correlation_id", "dispatched_effects", ["correlation_id"]
    )
    op.create_index("ix_dispatched_effects_agent_id", "dispatched_effects", ["agent_id"])
    op.create_index(
        "ix_dispatched_effects_approval_request_id",
        "dispatched_effects",
        ["approval_request_id"],
    )
    op.create_index(
        "ix_dispatched_effects_agent_state", "dispatched_effects", ["agent_id", "state"]
    )
    op.create_index(
        "ix_dispatched_effects_state_deadline",
        "dispatched_effects",
        ["state", "reconciliation_deadline"],
    )


def downgrade() -> None:
    op.drop_index("ix_dispatched_effects_state_deadline", table_name="dispatched_effects")
    op.drop_index("ix_dispatched_effects_agent_state", table_name="dispatched_effects")
    op.drop_index("ix_dispatched_effects_approval_request_id", table_name="dispatched_effects")
    op.drop_index("ix_dispatched_effects_agent_id", table_name="dispatched_effects")
    op.drop_index("ix_dispatched_effects_correlation_id", table_name="dispatched_effects")
    op.drop_table("dispatched_effects")
