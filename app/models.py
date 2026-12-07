from . import db
from datetime import datetime
from urllib.parse import quote_plus
import re
from werkzeug.security import generate_password_hash, check_password_hash

customer_admin = db.Table('customer_admin',
    db.Column('customer_id', db.Integer, db.ForeignKey('customer.id')),
    db.Column('admin_id', db.Integer, db.ForeignKey('user.id'))
)

service_professional = db.Table('service_professional',
    db.Column('service_id', db.Integer, db.ForeignKey('service.id'), primary_key=True),
    db.Column('professional_id', db.Integer, db.ForeignKey('professional.id'), primary_key=True)
)

service_location = db.Table('service_location',
    db.Column('service_id', db.Integer, db.ForeignKey('service.id'), primary_key=True),
    db.Column('location_id', db.Integer, db.ForeignKey('location.id'), primary_key=True)
)

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(150), unique=True, nullable=False)
    full_name = db.Column(db.String(128), nullable=False)
    # company_name deixou de ser único (slug público é o username). Permitir duplicidades.
    company_name = db.Column(db.String(64), nullable=False)
    password = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False)
    phone = db.Column(db.String(20))
    role = db.Column(db.String(50), nullable=False)   # e.g., 'admin', 'professional'
    cep = db.Column(db.String(10))
    logradouro = db.Column(db.String(128))
    numero = db.Column(db.String(10))
    cidade = db.Column(db.String(64))
    estado = db.Column(db.String(2))
    profile_photo = db.Column(db.String(256))  # caminho da foto
    cover_photo = db.Column(db.String(256))  # caminho da capa
    fcm_token = db.Column(db.String(256))  # Firebase Cloud Messaging token
    plan = db.Column(db.String(32), default="free")
    # Billing/trial fields
    cpf_encrypted = db.Column(db.String(256))
    cpf_hash = db.Column(db.String(128), index=True)
    trial_started_at = db.Column(db.DateTime, nullable=True)
    trial_ends_at = db.Column(db.DateTime, nullable=True)
    trial_consumed = db.Column(db.Boolean, default=False)
    subscription_status = db.Column(db.String(32), nullable=True)  # trial/active/canceled/expired
    subscription_provider = db.Column(db.String(32), nullable=True)  # e.g., 'mercadopago'
    subscription_id = db.Column(db.String(128), nullable=True)  # provider preapproval id
    current_period_end_at = db.Column(db.DateTime, nullable=True)
    canceled_at = db.Column(db.DateTime, nullable=True)

    def set_password(self, password):
        self.password = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password, password)

    @property
    def is_active(self):
        return True

    @property
    def is_authenticated(self):
        return True

    @property
    def is_anonymous(self):
        return False

    def get_id(self):
        return str(self.id)

class Professional(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    admin_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)  # cada profissional pertence a um admin
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    admin = db.relationship('User', backref='professionals')

class Service(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    duration = db.Column(db.Integer, nullable=False)
    price = db.Column(db.Float, nullable=False)
    photo = db.Column(db.String(256), nullable=True)
    admin_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    admin = db.relationship('User', backref='services')
    professionals = db.relationship('Professional', secondary=service_professional, backref='services')
    locations = db.relationship('Location', secondary=service_location, backref='services')

class Location(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    admin_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    admin = db.relationship('User', backref='locations')

class SalonButton(db.Model):
    __tablename__ = 'salon_button'

    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    button_type = db.Column(db.String(32), nullable=False, default='custom')
    title = db.Column(db.String(80), nullable=False)
    description = db.Column(db.String(255), nullable=True)
    is_active = db.Column(db.Boolean, nullable=False, default=True)
    sort_order = db.Column(db.Integer, nullable=False, default=0)
    phone = db.Column(db.String(30), nullable=True)
    address = db.Column(db.String(255), nullable=True)
    url = db.Column(db.String(500), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    admin = db.relationship('User', backref='salon_buttons')

    @staticmethod
    def preset_title(button_type):
        titles = {
            'whatsapp': 'WhatsApp',
            'location': 'Localização',
            'ebook': 'Ebook',
            'social': 'Redes sociais',
        }
        return titles.get((button_type or '').strip(), 'Link')

    def build_url(self):
        button_type = (self.button_type or '').strip()
        if button_type == 'whatsapp':
            digits = re.sub(r'\D', '', self.phone or '')
            if not digits:
                return ''
            return f'https://wa.me/{digits}'
        if button_type == 'location':
            address = (self.address or '').strip()
            if not address:
                return ''
            return f'https://www.google.com/maps/search/?api=1&query={quote_plus(address)}'
        if button_type in ('ebook', 'social'):
            value = (self.url or '').strip()
            if not value:
                return ''
            return value
        return ''

class LocationSchedule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    location_id = db.Column(db.Integer, db.ForeignKey('location.id'), nullable=False)
    weekday = db.Column(db.Integer, nullable=False)
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)
    break_start = db.Column(db.Time, nullable=True)
    break_end = db.Column(db.Time, nullable=True)
    # Se True, esta entrada é um evento com data única (usar `event_date`)
    is_event = db.Column(db.Boolean, default=False)
    event_date = db.Column(db.Date, nullable=True)

    location = db.relationship('Location', backref='schedules')

class Customer(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    birthdate = db.Column(db.Date, nullable=False)
    phone = db.Column(db.String(20), nullable=False, unique=False)
    email = db.Column(db.String(150), nullable=True)
    password = db.Column(db.String(255), nullable=True)
    admins = db.relationship('User', secondary=customer_admin, backref='customers')
    # Sugestão extra: email, data de cadastro, etc.

    def set_password(self, raw_password: str):
        self.password = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        if not self.password:
            return False
        return check_password_hash(self.password, raw_password)

class Appointment(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    customer_id = db.Column(db.Integer, db.ForeignKey('customer.id'), nullable=True)
    professional_id = db.Column(db.Integer, db.ForeignKey('professional.id'), nullable=False)
    service_id = db.Column(db.Integer, db.ForeignKey('service.id'), nullable=True)
    location_id = db.Column(db.Integer, db.ForeignKey('location.id'), nullable=True)
    appointment_time = db.Column(db.DateTime, nullable=False)
    created_at = db.Column(db.DateTime, nullable=True, default=datetime.utcnow, index=True)
    ativo = db.Column(db.Boolean, default=True)
    descricao = db.Column(db.String(255))
    duracao = db.Column(db.Integer)
    concluido = db.Column(db.Boolean, default=False, nullable=False)
    valor_real = db.Column(db.Numeric(10, 2), nullable=True)
    forma_pagamento = db.Column(db.String(50), nullable=True)

    customer = db.relationship('Customer', backref='appointments')
    professional = db.relationship('Professional', backref='appointments')
    service = db.relationship('Service', backref='appointments')
    location = db.relationship('Location', backref='appointments')

class ProfessionalSchedule(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    professional_id = db.Column(db.Integer, db.ForeignKey('professional.id'), nullable=False)
    weekday = db.Column(db.Integer, nullable=False)  # 0=segunda, 6=domingo
    start_time = db.Column(db.Time, nullable=False)
    end_time = db.Column(db.Time, nullable=False)
    break_start = db.Column(db.Time, nullable=True)
    break_end = db.Column(db.Time, nullable=True)

    professional = db.relationship('Professional', backref='schedules')

class Notification(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    message = db.Column(db.String(255), nullable=False)
    timestamp = db.Column(db.DateTime, index=True, default=datetime.utcnow)
    read = db.Column(db.Boolean, default=False)
    related_id = db.Column(db.Integer)
    related_type = db.Column(db.String(50))

    user = db.relationship('User', backref='notifications')


class WhatsAppReminderQueue(db.Model):
    __tablename__ = 'whatsapp_reminder_queue'

    id = db.Column(db.Integer, primary_key=True)
    admin_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    appointment_id = db.Column(db.Integer, db.ForeignKey('appointment.id'), nullable=False)
    customer_id = db.Column(db.Integer, db.ForeignKey('customer.id'), nullable=False)
    message_type = db.Column(db.String(32), nullable=False)
    status = db.Column(db.String(32), nullable=False, default='queued', index=True)
    scheduled_for = db.Column(db.DateTime, nullable=False, index=True)
    sent_at = db.Column(db.DateTime, nullable=True)
    attempts = db.Column(db.Integer, nullable=False, default=0)
    max_attempts = db.Column(db.Integer, nullable=False, default=3)
    dedupe_key = db.Column(db.String(255), nullable=False, unique=True, index=True)
    payload = db.Column(db.JSON, nullable=True)
    error_message = db.Column(db.Text, nullable=True)
    provider_message_id = db.Column(db.String(255), nullable=True)
    locked_at = db.Column(db.DateTime, nullable=True)
    lock_token = db.Column(db.String(255), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow, nullable=False)
    cancelled_at = db.Column(db.DateTime, nullable=True)

    admin = db.relationship('User', backref='whatsapp_reminders')
    appointment = db.relationship('Appointment', backref='whatsapp_reminders')
    customer = db.relationship('Customer', backref='whatsapp_reminders')



