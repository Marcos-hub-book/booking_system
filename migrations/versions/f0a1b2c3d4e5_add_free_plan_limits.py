"""add Free plan availability and appointment creation time

Revision ID: f0a1b2c3d4e5
Revises: d4e5f6a7b8c9
Create Date: 2026-12-07 00:00:00.000000
"""
from alembic import op
import sqlalchemy as sa


revision = 'f0a1b2c3d4e5'
down_revision = 'd4e5f6a7b8c9'
branch_labels = None
depends_on = None


def upgrade():
    with op.batch_alter_table('professional') as batch_op:
        batch_op.add_column(sa.Column('is_active', sa.Boolean(), nullable=False, server_default=sa.true()))

    with op.batch_alter_table('appointment') as batch_op:
        batch_op.add_column(sa.Column('created_at', sa.DateTime(), nullable=True))
        batch_op.create_index('ix_appointment_created_at', ['created_at'], unique=False)


def downgrade():
    with op.batch_alter_table('appointment') as batch_op:
        batch_op.drop_index('ix_appointment_created_at')
        batch_op.drop_column('created_at')

    with op.batch_alter_table('professional') as batch_op:
        batch_op.drop_column('is_active')
