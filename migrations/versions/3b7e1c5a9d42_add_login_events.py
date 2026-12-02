"""add login_events table

Revision ID: 3b7e1c5a9d42
Revises: 8acae0dc50b3
Create Date: 2026-12-02 20:45:00

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '3b7e1c5a9d42'
down_revision = '8acae0dc50b3'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('login_events',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ts', sa.DateTime(), nullable=False),
    sa.Column('ip', sa.String(length=45), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=True),
    sa.Column('role', sa.String(length=20), nullable=True),
    sa.Column('success', sa.Boolean(), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_login_events_ts'), 'login_events', ['ts'], unique=False)
    op.create_index(op.f('ix_login_events_ip'), 'login_events', ['ip'], unique=False)
    op.create_index(op.f('ix_login_events_username'), 'login_events', ['username'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_login_events_username'), table_name='login_events')
    op.drop_index(op.f('ix_login_events_ip'), table_name='login_events')
    op.drop_index(op.f('ix_login_events_ts'), table_name='login_events')
    op.drop_table('login_events')
