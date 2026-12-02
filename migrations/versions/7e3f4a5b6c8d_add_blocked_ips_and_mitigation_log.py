"""add blocked_ips and mitigation_actions tables

Revision ID: 7e3f4a5b6c8d
Revises: 6d2e3f4a5b7c
Create Date: 2026-12-02 22:00:00

"""
from alembic import op
import sqlalchemy as sa


revision = '7e3f4a5b6c8d'
down_revision = '6d2e3f4a5b7c'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('blocked_ips',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ip', sa.String(length=45), nullable=False),
    sa.Column('blocked_at', sa.DateTime(), nullable=False),
    sa.Column('blocked_until', sa.DateTime(), nullable=False),
    sa.Column('reason', sa.String(length=200), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_blocked_ips_ip', 'blocked_ips', ['ip'], unique=False)
    op.create_index('ix_blocked_ips_blocked_until', 'blocked_ips', ['blocked_until'], unique=False)
    op.create_table('mitigation_actions',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ts', sa.DateTime(), nullable=False),
    sa.Column('rule', sa.String(length=10), nullable=True),
    sa.Column('ip', sa.String(length=45), nullable=True),
    sa.Column('username', sa.String(length=64), nullable=True),
    sa.Column('action', sa.String(length=200), nullable=False),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index('ix_mitigation_actions_ts', 'mitigation_actions', ['ts'], unique=False)


def downgrade():
    op.drop_index('ix_mitigation_actions_ts', table_name='mitigation_actions')
    op.drop_table('mitigation_actions')
    op.drop_index('ix_blocked_ips_blocked_until', table_name='blocked_ips')
    op.drop_index('ix_blocked_ips_ip', table_name='blocked_ips')
    op.drop_table('blocked_ips')
