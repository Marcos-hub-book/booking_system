import os
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

os.environ['DATABASE_URL'] = 'sqlite:///:memory:'

import pytest
import pytz
from flask import g

from app import create_app, db
from app.models import Appointment, Customer, Professional, Service, User
from app.routes import (
    FREE_MONTHLY_BOOKING_LIMIT,
    _activate_free_plan,
    _month_utc_bounds,
    _monthly_booking_count,
    _reserve_free_booking_slot,
)
from app.models import WhatsAppReminderQueue
from app.whatsapp_service import enqueue_whatsapp_reminders_for_appointment
import app.routes as routes


@pytest.fixture
def app():
    app = create_app()
    app.config['TESTING'] = True
    with app.app_context():
        db.drop_all()
        db.create_all()
        yield app
        db.session.remove()


def create_account(plan='free', status='free'):
    admin = User(
        username='salon_test',
        full_name='Teste',
        company_name='Salon Test',
        password='hashed',
        email='admin@test.com',
        role='admin',
        plan=plan,
        subscription_status=status,
    )
    db.session.add(admin)
    db.session.flush()
    professional = Professional(name='Ana', admin_id=admin.id)
    customer = Customer(
        name='Maria',
        birthdate=date(1990, 1, 1),
        phone='5511999999999',
        email='maria@test.com',
    )
    service = Service(name='Corte', duration=60, price=80.0, admin_id=admin.id)
    db.session.add_all([professional, customer, service])
    db.session.flush()
    return admin, professional, customer, service


def add_appointments(professional, customer, amount, created_at=None, ativo=True):
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    created_at = created_at or now
    appointments = [
        Appointment(
            customer_id=customer.id,
            professional_id=professional.id,
            appointment_time=now + timedelta(days=1),
            created_at=created_at,
            ativo=ativo,
        )
        for _ in range(amount)
    ]
    db.session.add_all(appointments)
    db.session.flush()
    return appointments


def test_monthly_count_includes_cancellations_and_excludes_old_or_blocked_rows(app):
    admin, professional, customer, _ = create_account()
    start, end = _month_utc_bounds(
        pytz.timezone('America/Sao_Paulo').localize(datetime(2025, 5, 1))
    )
    db.session.add_all([
        Appointment(
            customer_id=customer.id,
            professional_id=professional.id,
            appointment_time=datetime(2025, 5, 2),
            created_at=start,
            ativo=False,
        ),
        Appointment(
            customer_id=customer.id,
            professional_id=professional.id,
            appointment_time=datetime(2025, 5, 2),
            created_at=start - timedelta(microseconds=1),
        ),
        Appointment(
            customer_id=customer.id,
            professional_id=professional.id,
            appointment_time=datetime(2025, 5, 2),
            created_at=end,
        ),
        Appointment(
            customer_id=None,
            professional_id=professional.id,
            appointment_time=datetime(2025, 5, 2),
            created_at=start,
        ),
    ])
    db.session.flush()

    assert _monthly_booking_count(admin.id, now=datetime(2025, 5, 15)) == 1


def test_free_reservation_stops_at_30_but_pro_is_unlimited(app):
    admin, professional, customer, _ = create_account()
    add_appointments(professional, customer, FREE_MONTHLY_BOOKING_LIMIT, ativo=False)
    db.session.commit()

    assert _monthly_booking_count(admin.id) == FREE_MONTHLY_BOOKING_LIMIT
    assert _reserve_free_booking_slot(admin) is False

    admin.plan = 'pro'
    db.session.commit()
    assert _reserve_free_booking_slot(admin) is True


def test_public_api_allows_30th_booking_then_returns_clear_limit_message(app):
    admin, professional, customer, service = create_account()
    add_appointments(professional, customer, FREE_MONTHLY_BOOKING_LIMIT - 1)
    db.session.commit()

    @app.before_request
    def authenticate_test_customer():
        g.customer_id = customer.id

    payload = {
        'service_id': service.id,
        'professional_id': professional.id,
        'date': (date.today() + timedelta(days=1)).isoformat(),
        'horario': '10:00',
    }
    with patch.object(routes, '_require_customer_auth', return_value=None), \
            patch.object(routes, '_is_slot_available', return_value=True), \
            patch.object(routes, 'enqueue_whatsapp_reminders_for_appointment'), \
            patch.object(routes, 'create_notification'):
        client = app.test_client()
        response = client.post(f'/api/{admin.username}/confirmar', json=payload)
        assert response.status_code == 200
        assert _monthly_booking_count(admin.id) == FREE_MONTHLY_BOOKING_LIMIT

        rejected = client.post(f'/api/{admin.username}/confirmar', json=payload)

    assert rejected.status_code == 429
    assert rejected.json['error'] == (
        'O salão atingiu o limite mensal de 30 agendamentos do plano Free.'
    )
    assert _monthly_booking_count(admin.id) == FREE_MONTHLY_BOOKING_LIMIT


def test_html_booking_flow_shows_limit_page_when_month_is_full(app):
    admin, professional, customer, service = create_account()
    add_appointments(professional, customer, FREE_MONTHLY_BOOKING_LIMIT)
    db.session.commit()

    @app.before_request
    def authenticate_test_customer():
        g.customer_id = customer.id

    with patch.object(routes, '_require_customer_auth', return_value=None), \
            patch.object(routes, '_is_slot_available', return_value=True):
        response = app.test_client().post(
            f'/{admin.username}/confirmar',
            query_string={
                'service_id': service.id,
                'professional_id': professional.id,
                'date': (date.today() + timedelta(days=1)).isoformat(),
                'horario': '10:00',
            },
        )

    assert response.status_code == 200
    assert 'atingiu o limite de 30 agendamentos' in response.get_data(as_text=True)
    assert _monthly_booking_count(admin.id) == FREE_MONTHLY_BOOKING_LIMIT


def test_manual_booking_flow_does_not_create_customer_after_limit(app):
    admin, professional, customer, _ = create_account()
    add_appointments(professional, customer, FREE_MONTHLY_BOOKING_LIMIT)
    db.session.commit()
    client = app.test_client()
    with client.session_transaction() as session:
        session['_user_id'] = str(admin.id)
        session['_fresh'] = True

    response = client.post('/dashboard/add_appointment', data={
        'customer_name': 'Novo cliente',
        'customer_phone': '5511888888888',
        'professional_id': professional.id,
        'appointment_time': (
            datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=1)
        ).strftime('%Y-%m-%d %H:%M'),
    })

    assert response.status_code == 302
    assert Customer.query.count() == 1
    assert _monthly_booking_count(admin.id) == FREE_MONTHLY_BOOKING_LIMIT


def test_free_plan_limits_professional_creation_and_financial_route(app):
    admin, _, _, _ = create_account()
    db.session.commit()
    client = app.test_client()
    with client.session_transaction() as session:
        session['_user_id'] = str(admin.id)
        session['_fresh'] = True

    response = client.post('/professionals/add', data={'name': 'Bruna'})

    assert response.status_code == 302
    assert Professional.query.filter_by(admin_id=admin.id).count() == 1
    assert client.get('/dashboard/relatorios').status_code == 403


def test_landing_page_distinguishes_free_and_pro_whatsapp_features(app):
    response = app.test_client().get('/')
    page = response.get_data(as_text=True)

    assert response.status_code == 200
    assert 'Até 30 agendamentos por mês' in page
    assert 'Sem painel financeiro ou lembretes automáticos pelo WhatsApp' in page
    assert 'Lembretes e mensagens automáticas pelo WhatsApp' in page
    assert 'Lembretes automáticos no PRO' in page


def test_free_plan_disables_whatsapp_and_deactivates_excess_professionals(app):
    admin, professional, customer, service = create_account(plan='pro', status='active')
    second_professional = Professional(name='Bruna', admin_id=admin.id)
    db.session.add(second_professional)
    db.session.flush()
    appointment = Appointment(
        customer_id=customer.id,
        professional_id=professional.id,
        service_id=service.id,
        appointment_time=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=2),
        ativo=True,
    )
    db.session.add(appointment)
    db.session.flush()
    queue_item = WhatsAppReminderQueue(
        admin_id=admin.id,
        appointment_id=appointment.id,
        customer_id=customer.id,
        message_type='reminder_24h',
        status='queued',
        scheduled_for=datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=1),
        dedupe_key='queued-reminder',
    )
    db.session.add(queue_item)
    db.session.commit()

    _activate_free_plan(admin, preferred_professional_id=second_professional.id)
    db.session.commit()

    assert Professional.query.filter_by(admin_id=admin.id, is_active=True).all() == [
        second_professional
    ]
    assert queue_item.status == 'cancelled'
    assert enqueue_whatsapp_reminders_for_appointment(appointment) == []
