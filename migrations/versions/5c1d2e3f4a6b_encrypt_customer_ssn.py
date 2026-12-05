"""add encrypted SSN columns to customer

Revision ID: 5c1d2e3f4a6b
Revises: 4a8f2c6d1e53
Create Date: 2026-12-02 21:40:00

"""
from alembic import op
import sqlalchemy as sa


revision = '5c1d2e3f4a6b'
down_revision = '4a8f2c6d1e53'
branch_labels = None
depends_on = None


def upgrade():
    op.add_column('customer', sa.Column('cust_ssn_enc', sa.String(length=80), nullable=True))
    op.add_column('customer', sa.Column('cust_ssn_hash', sa.String(length=64), nullable=True))
    op.create_index('ix_customer_cust_ssn_hash', 'customer', ['cust_ssn_hash'], unique=True)


def downgrade():
    op.drop_index('ix_customer_cust_ssn_hash', table_name='customer')
    with op.batch_alter_table('customer') as batch:
        batch.drop_column('cust_ssn_hash')
        batch.drop_column('cust_ssn_enc')
