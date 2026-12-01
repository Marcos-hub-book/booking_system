"""add service photo

Revision ID: d4e5f6a7b8c9
Revises: c8f9d0e1a2b3
Create Date: 2026-11-30 00:00:00.000000

"""
from alembic import op
import sqlalchemy as sa


revision = 'd4e5f6a7b8c9'
down_revision = 'c8f9d0e1a2b3'
branch_labels = None
depends_on = None


def upgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    service_columns = {column['name'] for column in inspector.get_columns('service')}
    if 'photo' not in service_columns:
        with op.batch_alter_table('service', schema=None) as batch_op:
            batch_op.add_column(sa.Column('photo', sa.String(length=256), nullable=True))


def downgrade():
    bind = op.get_bind()
    inspector = sa.inspect(bind)
    service_columns = {column['name'] for column in inspector.get_columns('service')}
    if 'photo' in service_columns:
        with op.batch_alter_table('service', schema=None) as batch_op:
            batch_op.drop_column('photo')
