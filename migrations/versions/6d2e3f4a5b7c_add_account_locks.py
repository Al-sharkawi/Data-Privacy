"""add account_locks table

Revision ID: 6d2e3f4a5b7c
Revises: 5c1d2e3f4a6b
Create Date: 2026-12-02 21:50:00

"""
from alembic import op
import sqlalchemy as sa


revision = '6d2e3f4a5b7c'
down_revision = '5c1d2e3f4a6b'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('account_locks',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=False),
    sa.Column('locked_at', sa.DateTime(), nullable=False),
    sa.Column('locked_until', sa.DateTime(), nullable=False),
    sa.Column('reason', sa.String(length=200), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_account_locks_username', 'account_locks', ['username'], unique=False)
    op.create_index('ix_account_locks_locked_until', 'account_locks', ['locked_until'], unique=False)


def downgrade():
    op.drop_index('ix_account_locks_locked_until', table_name='account_locks')
    op.drop_index('ix_account_locks_username', table_name='account_locks')
    op.drop_table('account_locks')
