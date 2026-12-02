"""Accelerate status-filtered inventory queries ordered by asset ID."""
from alembic import op

revision = "chris_0004"
down_revision = "chris_0003"
branch_labels = None
depends_on = None


def upgrade():
    op.create_index("ix_assets_status_id", "assets", ["status", "id"])


def downgrade():
    op.drop_index("ix_assets_status_id", table_name="assets")
