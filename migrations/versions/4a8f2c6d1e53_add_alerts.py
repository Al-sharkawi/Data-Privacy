"""add alerts table

Revision ID: 4a8f2c6d1e53
Revises: 3b7e1c5a9d42
Create Date: 2026-12-03 12:00:00

"""
from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision = '4a8f2c6d1e53'
down_revision = '3b7e1c5a9d42'
branch_labels = None
depends_on = None


def upgrade():
    op.create_table('alerts',
    sa.Column('id', sa.Integer(), nullable=False),
    sa.Column('ts', sa.DateTime(), nullable=False),
    sa.Column('rule', sa.String(length=10), nullable=False),
    sa.Column('severity', sa.String(length=10), nullable=False),
    sa.Column('ip', sa.String(length=45), nullable=False),
    sa.Column('username', sa.String(length=64), nullable=True),
    sa.Column('details', sa.String(length=255), nullable=True),
    sa.PrimaryKeyConstraint('id')
    )
    op.create_index(op.f('ix_alerts_ts'), 'alerts', ['ts'], unique=False)
    op.create_index(op.f('ix_alerts_rule'), 'alerts', ['rule'], unique=False)
    op.create_index(op.f('ix_alerts_ip'), 'alerts', ['ip'], unique=False)


def downgrade():
    op.drop_index(op.f('ix_alerts_ip'), table_name='alerts')
    op.drop_index(op.f('ix_alerts_rule'), table_name='alerts')
    op.drop_index(op.f('ix_alerts_ts'), table_name='alerts')
    op.drop_table('alerts')
