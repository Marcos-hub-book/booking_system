from flask import render_template, redirect, url_for, flash, request, Blueprint, abort, session, jsonify, g, current_app, make_response, send_from_directory
from flask_login import login_user, logout_user, login_required, current_user
from . import db, login_manager
from .models import User, Professional, Service, Appointment, Customer, ProfessionalSchedule, Location, LocationSchedule, SalonButton, service_professional, service_location, Notification
from .models import Location
from datetime import date, datetime, timedelta, timezone
from sqlalchemy import func, or_, and_
from sqlalchemy.exc import IntegrityError
from .forms import LoginForm, RegistrationForm, AppointmentForm
from sqlalchemy.orm import joinedload
from decimal import Decimal
from .whatsapp_service import (
    cancel_pending_whatsapp_reminders,
    cancel_pending_whatsapp_messages_for_admin,
    enqueue_whatsapp_reminders_for_appointment,
    process_whatsapp_queue,
    schedule_cancelation_message,
)
import os
import jwt
import hashlib
from cryptography.fernet import Fernet, InvalidToken
from werkzeug.utils import secure_filename
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
import requests
import locale
import cloudinary.uploader
import pytz
import firebase_admin
from firebase_admin import messaging


main = Blueprint('main', __name__)

@main.route('/sw.js')
def service_worker():
    return send_from_directory('static', 'sw.js')

@main.route('/firebase-messaging-sw.js')
def firebase_messaging_service_worker():
    return send_from_directory('static', 'firebase-messaging-sw.js')

#try:
   # locale.setlocale(locale.LC_TIME, 'pt_BR.UTF-8')
#except locale.Error:
    #locale.setlocale(locale.LC_TIME, 'C')'
dias = ['seg', 'ter', 'qua', 'qui', 'sex', 'sáb', 'dom']
meses = ['jan', 'fev', 'mar', 'abr', 'mai', 'jun', 'jul', 'ago', 'set', 'out', 'nov', 'dez']

# ==========================
# Plataforma Admin: login e painel de contas
# ==========================

def _platform_admin_authenticated():
    return session.get('platform_admin') is True

def _platform_admin_check_credentials(username, password):
    user_env = os.environ.get('PLATFORM_ADMIN_USER', 'platform')
    pass_env = os.environ.get('PLATFORM_ADMIN_PASS', 'platform123')
    return username == user_env and password == pass_env

@main.route('/platform/admin/login', methods=['GET', 'POST'])
def platform_admin_login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        if _platform_admin_check_credentials(username, password):
            session['platform_admin'] = True
            flash('Login de plataforma realizado com sucesso.', 'success')
            return redirect(url_for('main.platform_accounts'))
        flash('Credenciais inválidas.', 'danger')
        return render_template('platform_admin_login.html')
    return render_template('platform_admin_login.html')

@main.route('/platform/admin/logout', methods=['POST'])
def platform_admin_logout():
    session.pop('platform_admin', None)
    flash('Logout realizado.', 'success')
    return redirect(url_for('main.platform_admin_login'))

@main.route('/platform/accounts', methods=['GET'])
def platform_accounts():
    if not _platform_admin_authenticated():
        return redirect(url_for('main.platform_admin_login'))
    users = User.query.filter_by(role='admin').order_by(User.id.desc()).all()
    return render_template('platform_accounts.html', users=users)

# Ações de trial: iniciar, expirar, estender
@main.route('/platform/accounts/<int:user_id>/trial/start', methods=['POST'])
def platform_account_trial_start(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    if user.trial_consumed:
        flash('Usuário já consumiu o trial.', 'warning')
        return redirect(url_for('main.platform_accounts'))
    now = datetime.now()
    user.subscription_status = 'trial'
    user.trial_started_at = now
    user.trial_ends_at = now + timedelta(days=30)
    user.trial_consumed = True
    db.session.commit()
    flash('Trial iniciado por 30 dias.', 'success')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/trial/expire', methods=['POST'])
def platform_account_trial_expire(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    if user.subscription_status == 'trial':
        user.subscription_status = 'expired'
        user.trial_ends_at = datetime.now()
        db.session.commit()
        flash('Trial expirado imediatamente.', 'success')
    else:
        flash('Usuário não está em trial.', 'warning')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/trial/extend', methods=['POST'])
def platform_account_trial_extend(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    days = request.form.get('days', type=int) or 7
    if user.subscription_status == 'trial' and user.trial_ends_at:
        user.trial_ends_at += timedelta(days=days)
        db.session.commit()
        flash(f'Trial estendido em {days} dias.', 'success')
    else:
        flash('Usuário não está em trial ou trial não iniciado.', 'warning')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/trial/reset', methods=['POST'])
def platform_account_trial_reset(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    user.trial_started_at = None
    user.trial_ends_at = None
    user.trial_consumed = False
    user.subscription_status = None
    db.session.commit()
    flash('Trial resetado. Usuário pode iniciar novo trial.', 'success')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/trial/grant', methods=['POST'])
def platform_account_trial_grant(user_id):
    """Concede (ou reconcede) um trial por N dias, ignorando flags anteriores."""
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    days = request.form.get('days', type=int) or 30
    now = datetime.now()
    user.subscription_status = 'trial'
    user.trial_started_at = now
    user.trial_ends_at = now + timedelta(days=days)
    user.trial_consumed = True  # Mantém consumido para lógica normal, mas concedido manualmente
    db.session.commit()
    flash(f'Trial concedido por {days} dias.', 'success')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/delete', methods=['POST'])
def platform_account_delete(user_id):
    """Exclui a conta do admin e todos os recursos vinculados (profissionais, agendamentos, serviços, locais).
    Clientes vinculados: se ficarem sem outros admins, serão excluídos também.
    """
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    if user.role != 'admin':
        flash('Apenas contas admin podem ser removidas por esta ação.', 'danger')
        return redirect(url_for('main.platform_accounts'))
    try:
        # Profissionais e seus horários / agendamentos
        professionals = Professional.query.filter_by(admin_id=user.id).all()
        prof_ids = [p.id for p in professionals]
        if prof_ids:
            # Agendamentos
            Appointment.query.filter(Appointment.professional_id.in_(prof_ids)).delete(synchronize_session=False)
            # Horários de profissionais
            ProfessionalSchedule.query.filter(ProfessionalSchedule.professional_id.in_(prof_ids)).delete(synchronize_session=False)
        # Serviços (e tabelas de associação service_professional, service_location)
        services = Service.query.filter_by(admin_id=user.id).all()
        service_ids = [s.id for s in services]
        if service_ids:
            # Remove associações explícitas
            db.session.execute(service_professional.delete().where(service_professional.c.service_id.in_(service_ids)))
            db.session.execute(service_location.delete().where(service_location.c.service_id.in_(service_ids)))
            Service.query.filter(Service.id.in_(service_ids)).delete(synchronize_session=False)
        # Locais e horários de locais
        locations = Location.query.filter_by(admin_id=user.id).all()
        loc_ids = [l.id for l in locations]
        if loc_ids:
            LocationSchedule.query.filter(LocationSchedule.location_id.in_(loc_ids)).delete(synchronize_session=False)
            Location.query.filter(Location.id.in_(loc_ids)).delete(synchronize_session=False)
        # Desvincula clientes e remove órfãos
        customers = Customer.query.join(Customer.admins).filter(User.id == user.id).all()
        for c in customers:
            if user in c.admins:
                c.admins.remove(user)
        db.session.flush()
        # Exclui clientes que ficaram sem admins
        orphan_customers = [c for c in customers if len(c.admins) == 0]
        for oc in orphan_customers:
            Appointment.query.filter_by(customer_id=oc.id).delete(synchronize_session=False)
            db.session.delete(oc)
        # Finalmente remove o usuário
        db.session.delete(user)
        db.session.commit()
        flash('Conta e recursos associados excluídos com sucesso.', 'success')
    except Exception as e:
        db.session.rollback()
        current_app.logger.exception('Erro ao excluir conta: %s', e)
        flash('Falha ao excluir conta. Verifique logs.', 'danger')
    return redirect(url_for('main.platform_accounts'))
def _platform_admin_required():
    if not _platform_admin_authenticated():
        abort(403)
    return None

@main.route('/platform/accounts/<int:user_id>/plan/update', methods=['POST'])
def platform_account_plan_update(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    plan = (request.form.get('plan') or '').lower()
    if plan not in ('free','basic','pro','advanced','avancado'):
        flash('Plano inválido.', 'danger')
        return redirect(url_for('main.platform_accounts'))
    user.plan = 'advanced' if plan in ('advanced','avancado') else plan
    db.session.commit()
    flash('Plano atualizado manualmente.', 'success')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/activate/manual', methods=['POST'])
def platform_account_activate_manual(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    plan = (request.form.get('plan') or user.plan or 'basic').lower()
    days = request.form.get('days', type=int) or 30
    # Ativa assinatura manualmente
    user.plan = 'advanced' if plan in ('advanced','avancado') else plan
    user.subscription_status = 'active'
    user.subscription_provider = 'manual'
    user.subscription_id = f"manual-{user.id}-{int(datetime.utcnow().timestamp())}"
    user.current_period_end_at = datetime.now() + timedelta(days=days)
    db.session.commit()
    flash(f'Assinatura ativada manualmente ({user.plan.upper()}) por {days} dias.', 'success')
    return redirect(url_for('main.platform_accounts'))

@main.route('/platform/accounts/<int:user_id>/status/set', methods=['POST'])
def platform_account_status_set(user_id):
    _platform_admin_required()
    user = User.query.get_or_404(user_id)
    status = (request.form.get('status') or '').lower().strip()
    allowed = {'active','canceled','cancelled','expired','trial','none','inactive'}
    if status not in allowed:
        flash('Status inválido.', 'danger')
        return redirect(url_for('main.platform_accounts'))
    if status in ('none','inactive',''):
        user.subscription_status = None
    elif status in ('canceled','cancelled'):
        user.subscription_status = 'canceled'
    else:
        user.subscription_status = status
    # Nota: não alteramos plan aqui; use a ação específica para isso
    db.session.commit()
    flash('Status de assinatura atualizado manualmente.', 'success')
    return redirect(url_for('main.platform_accounts'))

@main.route('/dashboard/add_event', endpoint='dashboard_add_event', methods=['POST'])
@login_required
def dashboard_add_event():
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    # Bloqueio simples como um Appointment sem service/customer
    professional_id = request.form.get('professional_id', type=int)
    date_str = request.form.get('data')
    time_str = request.form.get('hora')
    duracao = request.form.get('duracao', type=int)
    descricao = (request.form.get('descricao') or '').strip()
    if not (professional_id and date_str and time_str and duracao):
        flash('Preencha profissional, data, hora e duração.', 'danger')
        return redirect(url_for('main.dashboard'))
    prof = Professional.query.filter_by(id=professional_id, admin_id=current_user.id, is_active=True).first()
    if not prof:
        flash('Profissional inválido.', 'danger')
        return redirect(url_for('main.dashboard'))
    try:
        appt_time = datetime.strptime(f"{date_str} {time_str}", '%Y-%m-%d %H:%M')
    except Exception:
        flash('Data/hora inválida.', 'danger')
        return redirect(url_for('main.dashboard'))
    # Cria como Appointment ativo, sem service_id/customer_id
    bloqueio = Appointment(
        customer_id=None,
        professional_id=prof.id,
        service_id=None,
        location_id=None,
        appointment_time=appt_time,
        ativo=True,
        descricao=descricao or 'Bloqueio',
        duracao=duracao
    )
    db.session.add(bloqueio)
    db.session.commit()
    flash('Bloqueio criado com sucesso.', 'success')
    return redirect(url_for('main.dashboard', data=appt_time.strftime('%Y-%m-%d')))

# Rota real para adicionar agendamento via dashboard
@main.route('/dashboard/add_appointment', endpoint='dashboard_add_appointment', methods=['POST'])
@login_required
def dashboard_add_appointment():
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    # Coleta dados do formulário

    customer_name = request.form.get('customer_name')
    customer_phone = request.form.get('customer_phone')
    customer_email = request.form.get('customer_email')
    customer_birthdate = request.form.get('customer_birthdate')
    professional_id = request.form.get('professional_id', type=int)
    service_id = request.form.get('service_id', type=int)
    location_id = request.form.get('location_id', type=int)
    appointment_time = request.form.get('appointment_time')
    descricao = request.form.get('descricao')
    duracao = request.form.get('duracao', type=int)

    # Validação básica: apenas nome do cliente, profissional e horário são obrigatórios
    if not (customer_name and professional_id and appointment_time):
        flash('Preencha nome do cliente, profissional e horário.', 'danger')
        return redirect(url_for('main.dashboard'))
    professional = Professional.query.filter_by(
        id=professional_id,
        admin_id=current_user.id,
        is_active=True,
    ).first()
    if not professional:
        flash('Profissional inválido ou inativo.', 'danger')
        return redirect(url_for('main.dashboard'))
    if is_free(current_user) and _monthly_booking_count(current_user.id) >= FREE_MONTHLY_BOOKING_LIMIT:
        flash('Este salão atingiu o limite mensal de 30 agendamentos do plano Free.', 'warning')
        return redirect(url_for('main.dashboard'))
    try:
        appt_time = datetime.strptime(appointment_time, '%Y-%m-%d %H:%M')
    except Exception:
        flash('Data/hora do agendamento inválida.', 'danger')
        return redirect(url_for('main.dashboard'))

    # Busca ou cria cliente (se telefone informado, busca por telefone; senão, busca por nome)
    customer = None
    if customer_phone:
        customer = Customer.query.filter_by(phone=customer_phone).first()
    if not customer:
        customer = Customer.query.filter_by(name=customer_name).first()
    if not customer:
        try:
            birthdate = datetime.strptime(customer_birthdate, '%Y-%m-%d').date() if customer_birthdate else datetime.now().date()
        except Exception:
            birthdate = datetime.now().date()
        customer = Customer(name=customer_name, phone=customer_phone, email=customer_email, birthdate=birthdate)
        customer.admins.append(current_user)
        db.session.add(customer)
    elif current_user not in customer.admins:
        customer.admins.append(current_user)

    if not _reserve_free_booking_slot(current_user):
        flash('Este salão atingiu o limite mensal de 30 agendamentos do plano Free.', 'warning')
        return redirect(url_for('main.dashboard'))

    appointment = Appointment(
        customer_id=customer.id,
        professional_id=professional_id,
        service_id=service_id,
        location_id=location_id,
        appointment_time=appt_time,
        ativo=True,
        descricao=descricao,
        duracao=duracao
    )
    db.session.add(appointment)
    db.session.commit()

    # Criar notificação
    service_name = Service.query.get(service_id).name if service_id else "horário"
    message = f"Novo agendamento: {customer.name} para {service_name} às {appt_time.strftime('%H:%M')}."
    create_notification(current_user.id, message, related_id=appointment.id, related_type='appointment')

    flash('Agendamento criado com sucesso!', 'success')
    return redirect(url_for('main.dashboard'))

@main.route('/dashboard/profile', endpoint='dashboard_profile', methods=['GET', 'POST'])
@login_required
def dashboard_profile():
    if current_user.role != 'admin':
        abort(403)
    if request.method == 'POST':
        # Atualiza dados básicos
        company_name = (request.form.get('company_name') or '').strip()
        full_name = (request.form.get('full_name') or '').strip()
        phone = (request.form.get('phone') or '').strip()
        changed = False
        if company_name and company_name != current_user.company_name:
            current_user.company_name = company_name
            changed = True
        if full_name and full_name != current_user.full_name:
            current_user.full_name = full_name
            changed = True
        if phone and phone != current_user.phone:
            current_user.phone = phone
            changed = True
        # Upload de foto de perfil
        file = request.files.get('profile_photo')
        if file and file.filename:
            try:
                result = cloudinary.uploader.upload(
                    file,
                    folder="profile_photos",
                    public_id=f"user_{current_user.id}",
                    overwrite=True,
                    transformation=[
                        {"width": 200, "height": 200, "crop": "fill"},
                        {"quality": "auto"},
                        {"fetch_format": "auto"}
                    ]
                )

                current_user.profile_photo = result["secure_url"]
                changed = True
            except Exception as e:
                current_app.logger.exception('Falha ao salvar foto de perfil: %s', e)
                flash('Não foi possível salvar a foto de perfil.', 'danger')
        cover = request.files.get('cover_photo')
        if cover and cover.filename:
            try:
                result = cloudinary.uploader.upload(
                    cover,
                    folder="cover_photos",
                    public_id=f"user_{current_user.id}_cover",
                    overwrite=True,
                    transformation=[
                        {"width": 1200, "height": 400, "crop": "fill"},
                        {"quality": "auto"},
                        {"fetch_format": "auto"}
                    ]
                )

                current_user.cover_photo = result["secure_url"]
                changed = True

            except Exception as e:
                current_app.logger.exception('Falha ao salvar capa: %s', e)
                flash('Não foi possível salvar a capa.', 'danger')

        if changed:
            db.session.commit()
            flash('Perfil atualizado com sucesso.', 'success')
        else:
            flash('Nada para atualizar.', 'info')
        return redirect(url_for('main.dashboard_profile'))
    return render_template('dashboard_profile.html')


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@main.route('/')
def index():
    return render_template('index.html')

# Simple alias route used by templates; redirect to dashboard for admins or login otherwise
@main.route('/schedule')
def schedule():
    if current_user.is_authenticated and getattr(current_user, 'role', None) == 'admin':
        return redirect(url_for('main.dashboard'))
    return redirect(url_for('main.login'))


# ==========================
# Utilities and middleware
# ==========================

def _get_jwt_secret():
    # Reuse Flask SECRET_KEY for signing customer JWTs unless CUSTOMER_JWT_SECRET is set
    return os.environ.get('CUSTOMER_JWT_SECRET', current_app.config.get('SECRET_KEY'))


def _create_customer_jwt(customer_id: int, name: str, admin_id: int, expires_days: int = 180):
    payload = {
        'sub': f'cust:{customer_id}',
        'cid': customer_id,
        'name': name,
        'aid': admin_id,
        'iat': datetime.now(timezone.utc),
        'exp': datetime.now(timezone.utc) + timedelta(days=expires_days)
    }
    token = jwt.encode(payload, _get_jwt_secret(), algorithm='HS256')
    return token


def _verify_customer_jwt(token: str):
    try:
        payload = jwt.decode(token, _get_jwt_secret(), algorithms=['HS256'])
        return payload
    except Exception:
        return None


@main.before_app_request
def load_customer_from_cookie():
    # Bridge cookie-based customer auth to session for existing flow compatibility
    token = request.cookies.get('customer_jwt')
    if not token:
        g.customer_id = None
        g.customer_name = None
        return
    payload = _verify_customer_jwt(token)
    if not payload:
        g.customer_id = None
        g.customer_name = None
        return
    g.customer_id = payload.get('cid')
    g.customer_name = payload.get('name')
    session['customer_id'] = g.customer_id


@main.app_context_processor
def inject_customer_name():
    return {'customer_name': getattr(g, 'customer_name', None)}

@main.app_context_processor
def inject_profile_photo_helper():
    def image_url(path: str | None, default: str = 'default.png'):
        if not path:
            return url_for('static', filename=default)

        p = str(path).strip()

        # 🔥 Se já for URL externa (Cloudinary), retorna direto
        if p.startswith('http://') or p.startswith('https://'):
            return p

        # 🔁 Compatibilidade com imagens antigas locais
        p = p.replace('\\', '/').lstrip('/')
        if p.startswith('static/'):
            p = p[len('static/'):]
        return url_for('static', filename=p)
    return {'image_url': image_url}

# ==========================
# Billing/Plans helpers
# ==========================

def _get_cpf_key():
    """Return a valid Fernet key (base64 url-safe 32 bytes).
    Production-like: require CPF_ENCRYPTION_KEY to be set and valid; no fallback generation.
    """
    key = os.environ.get('CPF_ENCRYPTION_KEY')
    if not key:
        raise RuntimeError('CPF_ENCRYPTION_KEY não configurada no ambiente.')
    try:
        # validate
        Fernet(key.encode('utf-8'))
    except Exception as e:
        raise RuntimeError('CPF_ENCRYPTION_KEY inválida. Deve ser base64 url-safe de 32 bytes.') from e
    return key

def _encrypt_cpf(cpf_digits: str) -> str:
    f = Fernet(_get_cpf_key())
    return f.encrypt(cpf_digits.encode('utf-8')).decode('utf-8')

def _hash_cpf(cpf_digits: str) -> str:
    salt = os.environ.get('CPF_HASH_SALT', 'salt')
    return hashlib.sha256((cpf_digits + '|' + salt).encode('utf-8')).hexdigest()

def is_advanced(user: User) -> bool:
    return (user.plan or 'free').lower() in ('advanced','avancado')

# ==========================
# Assinatura: estado e restrições
# ==========================

def _is_account_in_good_standing(user: User) -> bool:
    """Conta apta para uso/link público: ativa ou em trial não expirado."""
    status = (user.subscription_status or '').lower()
    if status == 'free' and _plan(user) == 'free':
        return True
    if status == 'active':
        if user.current_period_end_at and user.current_period_end_at < datetime.utcnow():
            _activate_free_plan(user)
            db.session.commit()
            return True
        return True
    if status == 'trial':
        if user.trial_ends_at:
            if user.trial_ends_at.date() < datetime.today().date():
                _activate_free_plan(user)
                db.session.commit()
                return True
            return True
        return True
    if status in ('canceled', 'cancelled', 'expired'):
        _activate_free_plan(user)
        db.session.commit()
        return True
    return False

def _require_account_active_for_modifications():
    """Bloqueia ações de escrita quando conta está inativa/expirada."""
    if not _is_account_in_good_standing(current_user):
        flash('Sua conta está inativa ou com o plano expirado. Assine para continuar usando.', 'warning')
        return redirect(url_for('main.billing_expired'))
    return None

def _public_link_allowed(admin: User) -> bool:
    """Se o link público do salão deve responder."""
    return _is_account_in_good_standing(admin)

# ==========================
# Helpers de Plano (Free/Basic/Pro)
# ==========================

def _plan(user: User) -> str:
    return (user.plan or 'free').lower()

def is_free(user: User) -> bool:
    return _plan(user) == 'free'

FREE_MONTHLY_BOOKING_LIMIT = 30

def _professional_limit(user: User):
    return {
        'free': 1,
        'basic': 1,
        'pro': 2,
        'advanced': 5,
        'avancado': 5,
    }.get(_plan(user))

def _month_utc_bounds(now=None):
    local_tz = pytz.timezone('America/Sao_Paulo')
    if now is None:
        local_now = datetime.now(local_tz)
    elif now.tzinfo is None:
        local_now = local_tz.localize(now)
    else:
        local_now = now.astimezone(local_tz)
    start_local = local_tz.localize(datetime(local_now.year, local_now.month, 1))
    if local_now.month == 12:
        end_local = local_tz.localize(datetime(local_now.year + 1, 1, 1))
    else:
        end_local = local_tz.localize(datetime(local_now.year, local_now.month + 1, 1))
    start_utc = start_local.astimezone(pytz.UTC).replace(tzinfo=None)
    end_utc = end_local.astimezone(pytz.UTC).replace(tzinfo=None)
    return start_utc, end_utc

def _monthly_booking_count(admin_id, now=None):
    start_utc, end_utc = _month_utc_bounds(now)
    return db.session.query(func.count(Appointment.id)).join(Professional).filter(
        Professional.admin_id == admin_id,
        Appointment.customer_id.isnot(None),
        Appointment.created_at >= start_utc,
        Appointment.created_at < end_utc,
    ).scalar() or 0

def _reserve_free_booking_slot(admin):
    locked_admin = User.query.filter_by(id=admin.id).populate_existing().with_for_update().first()
    if not locked_admin:
        db.session.rollback()
        return False
    if not is_free(locked_admin):
        return True
    if _monthly_booking_count(admin.id) >= FREE_MONTHLY_BOOKING_LIMIT:
        db.session.rollback()
        return False
    return True

def _activate_free_plan(user, preferred_professional_id=None):
    User.query.filter_by(id=user.id).populate_existing().with_for_update().first()
    professionals = Professional.query.filter_by(admin_id=user.id).order_by(Professional.id.asc()).all()
    active_professionals = [professional for professional in professionals if professional.is_active]
    keep_id = preferred_professional_id
    if keep_id is None:
        keep_id = (active_professionals or professionals)[0].id if (active_professionals or professionals) else None
    for professional in professionals:
        professional.is_active = professional.id == keep_id
    user.plan = 'free'
    user.subscription_status = 'free'
    user.current_period_end_at = None
    cancel_pending_whatsapp_messages_for_admin(user.id)

def is_basic(user: User) -> bool:
    return _plan(user) == 'basic'

def is_pro(user: User) -> bool:
    return _plan(user) == 'pro'

def ensure_default_professional(admin: User) -> Professional:
    """No BASIC, garante um único profissional padrão com o nome da empresa."""
    prof = Professional.query.filter_by(admin_id=admin.id).first()
    if prof:
        return prof
    prof = Professional(name=admin.company_name, admin_id=admin.id)
    db.session.add(prof)
    db.session.commit()
    return prof

# ==========================
# Helpers: disponibilidade/validação de slots
# ==========================

def _is_slot_available(professional: Professional, start_dt: datetime, duration: int, admin_user: User, location_id: int | None = None) -> bool:
    weekday = start_dt.weekday()
    # Janelas do profissional
    schedules = ProfessionalSchedule.query.filter_by(professional_id=professional.id, weekday=weekday).all()
    # Janelas do Local (apenas BASIC)
    loc_schedules = []
    if is_basic(admin_user) and location_id:
        loc_schedules = LocationSchedule.query.filter_by(location_id=location_id, weekday=weekday).all()
    # Se profissional sem janela, usar do Local em BASIC
    if not schedules and loc_schedules:
        class S: pass
        schedules = []
        for lsch in loc_schedules:
            s = S()
            s.start_time = lsch.start_time
            s.end_time = lsch.end_time
            s.break_start = lsch.break_start
            s.break_end = lsch.break_end
            schedules.append(s)
    if not schedules:
        return False
    end_dt = start_dt + timedelta(minutes=duration)
    # Verifica se cai dentro de alguma janela e não em pausas
    inside_any = False
    for sch in schedules:
        s = datetime.combine(start_dt.date(), sch.start_time)
        e = datetime.combine(start_dt.date(), sch.end_time)
        if start_dt >= s and end_dt <= e:
            # pausa do profissional
            if sch.break_start and sch.break_end:
                bs = datetime.combine(start_dt.date(), sch.break_start)
                be = datetime.combine(start_dt.date(), sch.break_end)
                if start_dt < be and end_dt > bs:
                    continue
            inside_any = True
            break
    if not inside_any:
        return False
    # Se local ativo, validar também a janela/pausa do local
    if loc_schedules:
        inside_loc = False
        for lsch in loc_schedules:
            ls = datetime.combine(start_dt.date(), lsch.start_time)
            le = datetime.combine(start_dt.date(), lsch.end_time)
            if start_dt >= ls and end_dt <= le:
                if lsch.break_start and lsch.break_end:
                    lbs = datetime.combine(start_dt.date(), lsch.break_start)
                    lbe = datetime.combine(start_dt.date(), lsch.break_end)
                    if start_dt < lbe and end_dt > lbs:
                        continue
                inside_loc = True
                break
        if not inside_loc:
            return False
    # Conflitos com agendamentos/bloqueios existentes
    ags = Appointment.query.filter(
        Appointment.professional_id == professional.id,
        func.date(Appointment.appointment_time) == start_dt.date(),
        Appointment.ativo == True
    ).all()
    for ag in ags:
        if ag.service_id:
            d = Service.query.get(ag.service_id).duration
        else:
            d = ag.duracao or 0
        a_s = ag.appointment_time
        a_e = a_s + timedelta(minutes=d)
        if start_dt < a_e and end_dt > a_s:
            return False
    return True

@main.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        email = (form.email.data or '').strip().lower()
        user = User.query.filter(func.lower(User.email) == email).first()
        if user and user.check_password(form.password.data):
            login_user(user, remember=True)
            flash('Login successful!', 'success')
            return redirect(url_for('main.dashboard'))
        flash('Login failed. Check your email and password.', 'danger')
    return render_template('login.html', form=form)


def _generate_admin_password_reset_token(user_id: int):
    return _get_password_reset_serializer().dumps({'uid': user_id, 'kind': 'admin'})


def _verify_admin_password_reset_token(token: str, max_age: int = 3600):
    try:
        data = _get_password_reset_serializer().loads(token, max_age=max_age)
        if data.get('kind') != 'admin':
            return None
        return data.get('uid')
    except (BadSignature, SignatureExpired):
        return None


@main.route('/login/esqueci-senha', methods=['GET', 'POST'])
def professional_forgot_password():
    message = None
    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        user = User.query.filter(func.lower(User.email) == email).first()
        if user and user.email:
            try:
                token = _generate_admin_password_reset_token(user.id)
                reset_url = url_for('main.professional_reset_password', token=token, _external=True)
                body = (
                    f"Olá {user.full_name or user.company_name or user.email},\n\n"
                    "Clique no link abaixo para redefinir sua senha da sua conta:\n"
                    f"{reset_url}\n\n"
                    "Se você não solicitou essa alteração, ignore esta mensagem."
                )
                _send_email('Redefinição de senha', user.email, body)
                message = 'Enviamos um email com instruções para redefinir sua senha.'
            except Exception as exc:
                current_app.logger.exception('Falha ao enviar email de reset para usuário admin: %s', exc)
                message = 'Não foi possível enviar o email. Verifique a configuração de email.'
        else:
            message = 'Se o cadastro existir e tiver email, você receberá uma mensagem em breve.'
    return render_template('professional_forgot_password.html', message=message)


@main.route('/login/reset-senha/<token>', methods=['GET', 'POST'])
def professional_reset_password(token):
    user_id = _verify_admin_password_reset_token(token)
    if not user_id:
        flash('Link inválido ou expirado.', 'danger')
        return redirect(url_for('main.login'))

    user = User.query.get(user_id)
    if not user:
        flash('Conta inválida.', 'danger')
        return redirect(url_for('main.login'))

    if request.method == 'POST':
        password = (request.form.get('password') or '').strip()
        confirm_password = (request.form.get('confirm_password') or '').strip()
        if len(password) < 6:
            flash('Senha deve ter ao menos 6 caracteres.', 'danger')
            return render_template('professional_reset_password.html', token=token)
        if password != confirm_password:
            flash('As senhas não coincidem.', 'danger')
            return render_template('professional_reset_password.html', token=token)
        user.set_password(password)
        db.session.commit()
        flash('Senha redefinida com sucesso. Agora faça login.', 'success')
        return redirect(url_for('main.login'))

    return render_template('professional_reset_password.html', token=token)


# ==========================
# Customer phone login (password-based) pages and APIs
# ==========================

@main.route('/<salao_slug>/entrar', methods=['GET'])
def login_phone_screen(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    next_url = request.args.get('next') or url_for('main.cliente_opcoes', salao_slug=salao_slug)
    if not next_url.startswith('/'):
        next_url = url_for('main.cliente_opcoes', salao_slug=salao_slug)
    # If already authenticated as customer, go straight to the requested destination
    if getattr(g, 'customer_id', None):
        return redirect(next_url)
    return render_template('cliente_login_phone.html', salao_slug=salao_slug, admin=admin, next_url=next_url)


def _normalize_phone(raw: str) -> str | None:
    if not raw:
        return None
    digits = ''.join(c for c in str(raw) if c.isdigit())
    # If comes with country code (e.g., 55 + 11 digits), keep last 11 for BR default
    if len(digits) > 11 and digits.startswith('55'):
        digits = digits[-11:]
    return digits if len(digits) == 11 else None


def _is_email(value: str) -> bool:
    value = (value or '').strip().lower()
    return '@' in value and '.' in value and ' ' not in value


def _lookup_customer_by_identifier(identifier: str):
    identifier = (identifier or '').strip()
    if _is_email(identifier):
        return Customer.query.filter(func.lower(Customer.email) == identifier.lower()).first()
    phone = _normalize_phone(identifier)
    if phone:
        return Customer.query.filter_by(phone=phone).first()
    return None


def _get_email_config():
    return {
        'resend_api_key': os.environ.get('RESEND_API_KEY') or current_app.config.get('RESEND_API_KEY'),
        'sender': (
            os.environ.get('RESEND_FROM')
            or os.environ.get('MAIL_DEFAULT_SENDER')
            or current_app.config.get('RESEND_FROM')
            or current_app.config.get('MAIL_DEFAULT_SENDER')
        ),
        'server': os.environ.get('MAIL_SERVER') or current_app.config.get('MAIL_SERVER'),
        'port': int(os.environ.get('MAIL_PORT') or current_app.config.get('MAIL_PORT') or 0),
        'username': os.environ.get('MAIL_USERNAME') or current_app.config.get('MAIL_USERNAME'),
        'password': os.environ.get('MAIL_PASSWORD') or current_app.config.get('MAIL_PASSWORD'),
        'use_tls': os.environ.get('MAIL_USE_TLS', str(current_app.config.get('MAIL_USE_TLS', 'True'))).lower() in ['true', '1', 'yes'],
        'use_ssl': os.environ.get('MAIL_USE_SSL', str(current_app.config.get('MAIL_USE_SSL', 'False'))).lower() in ['true', '1', 'yes'],
    }


def _send_email(subject: str, recipient: str, body: str):
    cfg = _get_email_config()

    if cfg['resend_api_key'] and cfg['sender']:
        payload = {
            'from': cfg['sender'],
            'to': [recipient],
            'subject': subject,
            'text': body,
        }
        try:
            response = requests.post(
                'https://api.resend.com/emails',
                headers={'Authorization': f"Bearer {cfg['resend_api_key']}", 'Content-Type': 'application/json'},
                json=payload,
                timeout=20,
            )
            if response.status_code >= 400:
                detail = response.text.strip() or response.reason
                raise RuntimeError(f'Resend API error {response.status_code}: {detail}')
            return
        except requests.RequestException as exc:
            current_app.logger.exception('Falha ao enviar email via Resend: %s', exc)
            raise RuntimeError(f'Falha ao enviar email via Resend: {exc}') from exc

    if not cfg['server'] or not cfg['username'] or not cfg['password'] or not cfg['sender']:
        raise RuntimeError('Email não está configurado. Defina RESEND_API_KEY/RESEND_FROM ou configure SMTP.')

    msg = MIMEMultipart()
    msg['From'] = cfg['sender']
    msg['To'] = recipient
    msg['Subject'] = subject
    msg.attach(MIMEText(body, 'plain', 'utf-8'))
    if cfg['use_ssl']:
        server = smtplib.SMTP_SSL(cfg['server'], cfg['port'])
    else:
        server = smtplib.SMTP(cfg['server'], cfg['port'])
        if cfg['use_tls']:
            server.starttls()
    server.login(cfg['username'], cfg['password'])
    server.sendmail(cfg['sender'], [recipient], msg.as_string())
    server.quit()


def _get_password_reset_serializer():
    return URLSafeTimedSerializer(_get_jwt_secret())


def _generate_password_reset_token(customer_id: int):
    return _get_password_reset_serializer().dumps({'cid': customer_id})


def _verify_password_reset_token(token: str, max_age: int = 3600):
    try:
        data = _get_password_reset_serializer().loads(token, max_age=max_age)
        return data.get('cid')
    except (BadSignature, SignatureExpired):
        return None


# Verifica se existe cliente por telefone ou email (sem criar conta)
@main.route('/api/auth/check_identifier', methods=['POST'])
def api_auth_check_identifier():
    data = request.get_json(silent=True) or request.form or {}
    salao_slug = (data.get('salao_slug') or '').strip()
    admin = User.query.filter_by(username=salao_slug, role='admin').first()
    if not admin:
        return jsonify({'ok': False, 'error': 'salon_not_found'}), 404
    identifier = (data.get('identifier') or '').strip()
    if not identifier:
        return jsonify({'ok': False, 'error': 'missing_identifier'}), 400
    customer = _lookup_customer_by_identifier(identifier)
    if not customer:
        return jsonify({'ok': True, 'exists': False})
    return jsonify({'ok': True, 'exists': True, 'name': customer.name})


# Login por telefone ou email + senha (gera cookie JWT do cliente)
@main.route('/api/auth/login', methods=['POST'])
def api_auth_login():
    data = request.get_json(silent=True) or {}
    salao_slug = (data.get('salao_slug') or '').strip()
    admin = User.query.filter_by(username=salao_slug, role='admin').first()
    if not admin:
        return jsonify({'ok': False, 'error': 'salon_not_found'}), 404
    identifier = (data.get('identifier') or '').strip()
    password = (data.get('password') or '').strip()
    next_url = (data.get('next') or '').strip()
    if not next_url.startswith('/'):
        next_url = url_for('main.cliente_opcoes', salao_slug=salao_slug)
    if not (identifier and password):
        return jsonify({'ok': False, 'error': 'missing_fields'}), 400
    customer = _lookup_customer_by_identifier(identifier)
    if not customer or not customer.check_password(password):
        return jsonify({'ok': False, 'error': 'invalid_credentials'}), 401
    if admin not in customer.admins:
        customer.admins.append(admin)
        db.session.commit()
    jwt_token = _create_customer_jwt(customer.id, customer.name, admin.id)
    resp = jsonify({'ok': True, 'next': next_url})
    max_age = 60 * 60 * 24 * 180
    resp.set_cookie('customer_jwt', jwt_token, max_age=max_age, httponly=True, secure=False, samesite='Lax', path='/')
    return resp


# Registro de novo cliente (ou completa cadastro) e autentica
@main.route('/api/auth/register', methods=['POST'])
def api_auth_register():
    data = request.get_json(silent=True) or {}
    salao_slug = (data.get('salao_slug') or '').strip()
    admin = User.query.filter_by(username=salao_slug, role='admin').first()
    if not admin:
        return jsonify({'ok': False, 'error': 'salon_not_found'}), 404
    identifier = (data.get('identifier') or '').strip()
    phone = _normalize_phone(data.get('phone')) or (_normalize_phone(identifier) if not _is_email(identifier) else None)
    first_name = (data.get('firstName') or '').strip()
    last_name = (data.get('lastName') or '').strip()
    email = (data.get('email') or '').strip().lower() or (identifier.strip().lower() if _is_email(identifier) else None)
    password = (data.get('password') or '').strip()
    next_url = (data.get('next') or '').strip()
    if not next_url.startswith('/'):
        next_url = url_for('main.cliente_opcoes', salao_slug=salao_slug)
    if not (first_name and email and password and phone):
        return jsonify({'ok': False, 'error': 'missing_fields'}), 400
    if not _is_email(email):
        return jsonify({'ok': False, 'error': 'invalid_email'}), 400
    full_name = f"{first_name} {last_name}".strip()
    birthdate = (data.get('birthdate') or '').strip()
    bd = datetime.now().date()
    if birthdate:
        try:
            bd = datetime.strptime(birthdate, '%Y-%m-%d').date()
        except Exception:
            return jsonify({'ok': False, 'error': 'invalid_birthdate'}), 400
    # Do not merge or update existing customers here. If email or phone is already
    # registered, refuse the registration and ask the user to recover the password.
    if phone:
        existing_phone = Customer.query.filter_by(phone=phone).first()
        if existing_phone:
            return jsonify({'ok': False, 'error': 'phone_taken'}), 400
    if email:
        existing_email = Customer.query.filter(func.lower(Customer.email) == email.lower()).first()
        if existing_email:
            return jsonify({'ok': False, 'error': 'email_taken'}), 400

    # Create new customer record
    customer = Customer(name=full_name, birthdate=bd, phone=phone or '', email=email)
    customer.set_password(password)
    db.session.add(customer)
    db.session.commit()
    if admin not in customer.admins:
        customer.admins.append(admin)
        db.session.commit()
    jwt_token = _create_customer_jwt(customer.id, customer.name, admin.id)
    resp = jsonify({'ok': True, 'next': next_url})
    max_age = 60 * 60 * 24 * 180
    resp.set_cookie('customer_jwt', jwt_token, max_age=max_age, httponly=True, secure=False, samesite='Lax', path='/')
    return resp


@main.route('/logout-customer', methods=['POST'])
def logout_customer():
    resp = jsonify({'ok': True})
    resp.set_cookie('customer_jwt', '', expires=0, path='/')
    session.pop('customer_id', None)
    return resp

@main.route('/<salao_slug>/cliente/adicionar-email', methods=['GET', 'POST'])
def cliente_add_email(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    if not getattr(g, 'customer_id', None):
        return redirect(url_for('main.login_phone_screen', salao_slug=salao_slug))
    customer = Customer.query.get(g.customer_id)
    if not customer:
        return redirect(url_for('main.login_phone_screen', salao_slug=salao_slug))
    if customer.email:
        return redirect(url_for('main.cliente_opcoes', salao_slug=salao_slug))
    if request.method == 'POST':
        email = (request.form.get('email') or '').strip().lower()
        if not email or '@' not in email:
            flash('Informe um email válido.', 'danger')
            return render_template('cliente_add_email.html', salao_slug=salao_slug, email='')
        existing = Customer.query.filter(func.lower(Customer.email) == email.lower(), Customer.id != customer.id).first()
        if existing:
            flash('Este email já está em uso. Escolha outro.', 'danger')
            return render_template('cliente_add_email.html', salao_slug=salao_slug, email=email)
        customer.email = email
        db.session.commit()
        flash('Email cadastrado com sucesso.', 'success')
        return redirect(url_for('main.cliente_opcoes', salao_slug=salao_slug))
    return render_template('cliente_add_email.html', salao_slug=salao_slug, email='')

@main.route('/<salao_slug>/esqueci-senha', methods=['GET', 'POST'])
def cliente_forgot_password(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    message = None
    if request.method == 'POST':
        identifier = (request.form.get('identifier') or '').strip()
        customer = _lookup_customer_by_identifier(identifier)
        if customer and customer.email:
            try:
                token = _generate_password_reset_token(customer.id)
                reset_url = url_for('main.cliente_reset_password', token=token, _external=True)
                body = f"Olá {customer.name},\n\nClique no link abaixo para redefinir sua senha:\n{reset_url}\n\nSe você não solicitou essa alteração, ignore esta mensagem."
                _send_email('Redefinição de senha', customer.email, body)
                message = 'Enviamos um email com instruções para redefinir sua senha.'
            except Exception as exc:
                current_app.logger.exception('Falha ao enviar email de reset: %s', exc)
                message = 'Não foi possível enviar o email. Verifique a configuração de email.'
        else:
            message = 'Se o cadastro existir e tiver email, você receberá uma mensagem em breve.'
    return render_template('cliente_forgot_password.html', salao_slug=salao_slug, message=message)

@main.route('/reset-senha/<token>', methods=['GET', 'POST'])
def cliente_reset_password(token):
    customer_id = _verify_password_reset_token(token)
    if not customer_id:
        flash('Link inválido ou expirado.', 'danger')
        return redirect(url_for('main.index'))
    customer = Customer.query.get(customer_id)
    if not customer:
        flash('Conta inválida.', 'danger')
        return redirect(url_for('main.index'))
    if request.method == 'POST':
        password = (request.form.get('password') or '').strip()
        confirm_password = (request.form.get('confirm_password') or '').strip()
        if len(password) < 6:
            flash('Senha deve ter ao menos 6 caracteres.', 'danger')
            return render_template('cliente_reset_password.html', token=token)
        if password != confirm_password:
            flash('As senhas não coincidem.', 'danger')
            return render_template('cliente_reset_password.html', token=token)
        customer.set_password(password)
        db.session.commit()
        flash('Senha redefinida com sucesso. Agora faça login.', 'success')
        if customer.admins:
            return redirect(url_for('main.login_phone_screen', salao_slug=customer.admins[0].username))
        return redirect(url_for('main.index'))
    return render_template('cliente_reset_password.html', token=token)

@main.route('/register', methods=['GET', 'POST'])
def register():
    form = RegistrationForm()
    if form.validate_on_submit():
        # Normaliza valores principais
        username = (form.username.data or '').strip()
        email = (form.email.data or '').strip().lower()
        company_name = (form.company_name.data or '').strip()
        phone_norm = _normalize_phone(form.phone.data)
        # Verifica unicidade (evita IntegrityError direto)
        if len(username) < 3:
            flash('Usuário deve ter ao menos 3 caracteres.', 'danger')
            return render_template('register_wizard.html', form=form)
        if User.query.filter(func.lower(User.username) == username.lower()).first():
            flash('Este usuário já está em uso. Escolha outro.', 'danger')
            return render_template('register_wizard.html', form=form)
        if User.query.filter(func.lower(User.email) == email.lower()).first():
            flash('Este email já está cadastrado. Faça login ou use outro email.', 'danger')
            return render_template('register_wizard.html', form=form)
        # Nome da empresa pode repetir; apenas username (slug) precisa ser único.
        # Telefone único para proprietários (normalizado DDD+9 dígitos)
        if phone_norm and User.query.filter(User.phone == phone_norm).first():
            flash('Este telefone já está associado a outra conta.', 'danger')
            return render_template('register_wizard.html', form=form)
        # CPF validation (basic): ensure 11 digits and checksum
        raw_cpf = (form.cpf.data or '').strip()
        cpf_digits = ''.join([c for c in raw_cpf if c.isdigit()])
        if len(cpf_digits) != 11 or not _validate_cpf_checksum(cpf_digits):
            flash('CPF inválido. Use apenas números (11 dígitos).', 'danger')
            return render_template('register_wizard.html', form=form)
        # Verifica unicidade do CPF via hash (mesmo sem constraint no banco)
        try:
            hsh = _hash_cpf(cpf_digits)
        except Exception as e:
            current_app.logger.exception('Falha ao calcular hash do CPF: %s', e)
            flash('Falha de configuração de segurança (CPF). Contate o suporte.', 'danger')
            return render_template('register_wizard.html', form=form)
        if hsh and User.query.filter(User.cpf_hash == hsh).first():
            flash('Já existe uma conta com este CPF.', 'danger')
            return render_template('register_wizard.html', form=form)
        # Criptografa CPF (pode falhar se a chave não estiver configurada)
        try:
            enc = _encrypt_cpf(cpf_digits)
        except Exception as e:
            current_app.logger.exception('Falha na criptografia/validação do CPF: %s', e)
            flash('Falha de configuração de segurança (CPF). Configure a variável CPF_ENCRYPTION_KEY corretamente e tente novamente.', 'danger')
            return render_template('register_wizard.html', form=form)
        new_user = User(
            username=username,
            full_name=(form.full_name.data or '').strip(),
            company_name=company_name,
            phone=phone_norm or (form.phone.data or '').strip(),
            email=email,
            cep=form.cep.data,
            logradouro=form.logradouro.data,
            numero=form.numero.data,
            cidade=form.cidade.data,
            estado=(form.estado.data or '').upper()[:2],
            role='admin',
            plan="free",
            cpf_encrypted=enc,
            cpf_hash=hsh
        )
        new_user.set_password(form.password.data)
        db.session.add(new_user)
        try:
            db.session.commit()
        except IntegrityError as ie:
            db.session.rollback()
            if 'user_email_key' in str(ie.orig):
                flash('Email já cadastrado. Utilize outro ou faça login.', 'danger')
            elif 'user_username_key' in str(ie.orig) or 'username' in str(ie.orig).lower():
                flash('Usuário já cadastrado. Escolha outro.', 'danger')
            # company_name duplicado agora é permitido, ignoramos esse caso.
            else:
                flash('Não foi possível criar a conta. Tente novamente.', 'danger')
            return render_template('register_wizard.html', form=form)

        # Handle profile photo upload
        file = request.files.get('profile_photo')
        if file and file.filename:
            result = cloudinary.uploader.upload(
                file,
                folder="profile_photos",
                public_id=f"user_{new_user.id}",
                overwrite=True,
                transformation=[
                    {"width": 200, "height": 200, "crop": "fill"},
                    {"quality": "auto"},
                    {"fetch_format": "auto"}
                ]
            )

            new_user.profile_photo = result["secure_url"]
            db.session.commit()
        flash('Conta criada com sucesso! Escolha um plano para começar.', 'success')
        # Autentica o novo admin imediatamente para que o fluxo de planos/trial use este usuário
        try:
            login_user(new_user)
        except Exception:
            current_app.logger.warning('Não foi possível autenticar automaticamente o novo usuário após cadastro.')
        return redirect(url_for('main.planos'))
    # Usa o novo wizard multi-etapas em vez do formulário monolítico
    return render_template('register_wizard.html', form=form)

@main.route('/api/username_available', methods=['GET'])
def api_username_available():
    """Check if a username (salon slug) is available. Case-insensitive.
    Returns: { ok: bool, available: bool }
    """
    username = (request.args.get('username') or '').strip()
    if not username or len(username) < 3:
        return jsonify({'ok': False, 'available': False, 'error': 'invalid'}), 400
    exists = User.query.filter(func.lower(User.username) == username.lower()).first()
    return jsonify({'ok': True, 'available': exists is None})

def _validate_cpf_checksum(cpf: str) -> bool:
    # Basic CPF checksum validation
    if cpf == cpf[0] * 11:
        return False
    def calc(digs):
        s = sum(int(d)*w for d, w in zip(digs, range(len(digs)+1, 1, -1)))
        r = (s * 10) % 11
        return 0 if r == 10 else r      # corrigido: else
    d1 = calc(cpf[:9])
    d2 = calc(cpf[:9] + str(d1))
    return cpf[-2:] == f"{d1}{d2}"

@main.route('/planos', methods=['GET'])
@login_required
def planos():
    if current_user.role != 'admin':
        abort(403)
    return render_template(
        'planos.html',
        professionals=Professional.query.filter_by(admin_id=current_user.id).order_by(Professional.id.asc()).all(),
        monthly_booking_count=_monthly_booking_count(current_user.id) if is_free(current_user) else 0,
        monthly_booking_limit=FREE_MONTHLY_BOOKING_LIMIT,
        active_professional_count=Professional.query.filter_by(
            admin_id=current_user.id,
            is_active=True,
        ).count(),
    )

@main.route('/planos/free', methods=['POST'])
@login_required
def planos_free():
    if current_user.role != 'admin':
        abort(403)
    preferred_professional_id = request.form.get('professional_id', type=int)
    active_professionals = Professional.query.filter_by(
        admin_id=current_user.id,
        is_active=True,
    ).order_by(Professional.id.asc()).all()
    if len(active_professionals) > 1 and not preferred_professional_id:
        flash('Escolha qual profissional continuará ativo no plano Free.', 'warning')
        return redirect(url_for('main.planos'))
    if preferred_professional_id and not any(
        professional.id == preferred_professional_id
        for professional in active_professionals
    ):
        flash('Selecione um profissional ativo da sua conta.', 'danger')
        return redirect(url_for('main.planos'))

    if (
        current_user.subscription_provider == 'mercadopago'
        and current_user.subscription_id
        and current_user.subscription_status in ('active', 'pending')
    ):
        try:
            _mp_cancel_preapproval(current_user.subscription_id)
        except Exception:
            current_app.logger.exception('Falha ao cancelar assinatura ao mudar para Free.')
            flash('Não foi possível cancelar a cobrança no Mercado Pago. Tente novamente.', 'danger')
            return redirect(url_for('main.billing'))
        current_user.subscription_provider = None
        current_user.subscription_id = None
        current_user.canceled_at = datetime.now()

    _activate_free_plan(current_user, preferred_professional_id)
    db.session.commit()
    flash('Plano Free ativado. Seus dados foram preservados.', 'success')
    return redirect(url_for('main.dashboard'))

@main.route('/planos/trial', methods=['POST'])
@login_required
def planos_trial():
    if current_user.role != 'admin':
        abort(403)
    plan_code = (request.form.get('plan') or '').lower()
    if plan_code != 'pro':
        flash('Plano inválido.', 'danger')
        return redirect(url_for('main.planos'))
    # Trial eligibility: one per CPF (inclusive self) e não repetir para o mesmo usuário
    if not current_user.cpf_hash:
        flash('CPF ausente no cadastro. Atualize seu perfil.', 'danger')
        return redirect(url_for('main.planos'))
    if current_user.trial_consumed:
        flash('Você já utilizou um teste grátis anteriormente.', 'warning')
        return redirect(url_for('main.billing'))
    used = User.query.filter(User.cpf_hash == current_user.cpf_hash, User.trial_consumed == True, User.id != current_user.id).first()
    if used:
        flash('Você já utilizou um teste grátis anteriormente.', 'warning')
        return redirect(url_for('main.billing'))
    # Start trial
    now = datetime.now()
    current_user.plan = 'advanced' if plan_code in ('advanced','avancado') else plan_code
    current_user.subscription_status = 'trial'
    current_user.trial_started_at = now
    current_user.trial_ends_at = now + timedelta(days=30)
    current_user.trial_consumed = True
    db.session.commit()
    flash('Teste grátis iniciado! Aproveite 30 dias.', 'success')
    return redirect(url_for('main.dashboard'))

@main.route('/billing')
@login_required
def billing():
    if current_user.role != 'admin':
        abort(403)
    # Compute days left
    days_left = None
    if current_user.subscription_status == 'trial' and current_user.trial_ends_at:
        days_left = (current_user.trial_ends_at.date() - datetime.today().date()).days
    return render_template('billing.html', days_left=days_left)

@main.route('/billing/expired')
@login_required
def billing_expired():
    if current_user.role != 'admin':
        abort(403)
    return render_template('billing_expired.html')


@main.route('/billing/success')
@login_required
def billing_success():
    if current_user.role != 'admin':
        abort(403)
    preapproval_id = request.args.get('preapproval_id')
    # Se não veio na URL, tenta pegar do usuário
    if not preapproval_id and getattr(current_user, 'subscription_id', None):
        preapproval_id = current_user.subscription_id
    if preapproval_id:
        try:
            data = _mp_get_preapproval(preapproval_id)
            _apply_preapproval_to_user(current_user, data)
            db.session.commit()
            if current_user.subscription_status == 'active':
                flash('Assinatura ativada com sucesso!', 'success')
        except Exception as e:
            current_app.logger.exception("Erro ao confirmar assinatura: %s", e)
            flash('Falha ao confirmar assinatura.', 'danger')
    else:
        flash('ID da assinatura não encontrado.', 'warning')
    return render_template('billing_success.html')

# ==========================
# Webhook Mercado Pago
# ==========================
import hmac
import hashlib

@main.route('/webhook/mercadopago', methods=['POST'])
def webhook_mercadopago():
    # Opcional: validar assinatura/hmac se configurado no Mercado Pago
    # Exemplo: header 'X-Hub-Signature' ou 'X-Request-Signature'
    # signature = request.headers.get('X-Hub-Signature')
    # if signature:
    #     secret = os.environ.get('MP_WEBHOOK_SECRET', '')
    #     body = request.get_data()
    #     expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    #     if not hmac.compare_digest(signature, expected):
    #         return 'Invalid signature', 403


    # Log full payload for diagnostics
    try:
        data = request.get_json(silent=True) or {}
        current_app.logger.info(f"MercadoPago Webhook payload: {data}")
    except Exception as e:
        current_app.logger.error(f"Erro ao ler JSON do webhook: {e}")
        data = {}

    # Filtro: só processa eventos de preapproval
    event_type = data.get('type') or data.get('topic') or ''
    entity = data.get('entity') or ''
    # Mercado Pago pode enviar vários tipos de eventos, só queremos preapproval
    if event_type not in ['preapproval', 'subscription', 'subscription_preapproval'] and entity != 'preapproval':
        current_app.logger.info(f"Webhook ignorado: tipo de evento não é preapproval. type={event_type}, entity={entity}, payload={data}")
        return jsonify({'ok': False, 'ignored': True, 'reason': 'not preapproval event'}), 200

    # Try to extract preapproval_id from multiple possible fields
    preapproval_id = None
    if 'id' in data:
        preapproval_id = data['id']
    if not preapproval_id and isinstance(data.get('data'), dict):
        if 'id' in data['data']:
            preapproval_id = data['data']['id']
    if not preapproval_id and isinstance(data.get('resource'), dict):
        if 'id' in data['resource']:
            preapproval_id = data['resource']['id']
    # Às vezes 'resource' vem como string URL
    if not preapproval_id and isinstance(data.get('resource'), str):
        res = data.get('resource')
        if '/preapproval/' in res:
            try:
                preapproval_id = res.split('/preapproval/', 1)[1].split('?')[0].strip('/ ')
            except Exception:
                pass
    if not preapproval_id:
        preapproval_id = request.args.get('id')
    if not preapproval_id and 'subscription_id' in data:
        preapproval_id = data['subscription_id']
    # Alguns payloads trazem explicitamente 'preapproval_id' aninhado
    if not preapproval_id and isinstance(data.get('data'), dict):
        if 'preapproval_id' in data['data']:
            preapproval_id = data['data']['preapproval_id']

    if not preapproval_id:
        current_app.logger.warning(f"Webhook: preapproval_id not found. Payload: {data}, Args: {request.args}")
        return jsonify({'ok': False, 'error': 'preapproval_id not found'}), 400

    # Antes de chamar a API do MP, verifique se temos um usuário local com esse subscription_id.
    # Converte para string para evitar comparação varchar=bigint no banco
    preapproval_id = str(preapproval_id).strip()
    user = User.query.filter_by(subscription_id=preapproval_id).first()
    if not user:
        # Não temos esse ID localmente; provavelmente outro tipo de assinatura/evento.
        current_app.logger.info(f"Webhook ignorado: nenhum usuário local com subscription_id={preapproval_id}. Evitando chamada ao MP.")
        return jsonify({'ok': True, 'ignored': True, 'reason': 'unknown subscription_id'}), 200

    # Busca preapproval no MP e atualiza usuário
    try:
        current_app.logger.info(f"Webhook: preapproval_id recebido: {preapproval_id}")
        preapproval = _mp_get_preapproval(preapproval_id)
        current_app.logger.info(f"Webhook: preapproval data: {preapproval}")
        _apply_preapproval_to_user(user, preapproval)
        db.session.commit()
        current_app.logger.info(f"Webhook: assinatura atualizada para user_id={user.id}, status={user.subscription_status}")
        return jsonify({'ok': True, 'user_id': user.id, 'status': user.subscription_status})
    except Exception as e:
        current_app.logger.error(f"Webhook: erro ao processar preapproval_id={preapproval_id}. Exception: {e}")
        current_app.logger.exception('Erro no webhook Mercado Pago: %s', e)
        return jsonify({'ok': False, 'error': str(e), 'preapproval_id': preapproval_id}), 500

@main.route('/billing/cancel', methods=['POST'])
@login_required
def billing_cancel():
    if current_user.role != 'admin':
        abort(403)
    try:
        if (current_user.subscription_provider == 'mercadopago') and current_user.subscription_id:
            try:
                _mp_cancel_preapproval(current_user.subscription_id)
            except Exception as e:
                current_app.logger.exception('Erro ao cancelar no Mercado Pago: %s', e)
                flash('Não foi possível cancelar no Mercado Pago agora. Tente novamente em instantes.', 'warning')
                return redirect(url_for('main.billing'))
        # Atualiza estado local
        current_user.canceled_at = datetime.now()
        current_user.current_period_end_at = None
        _activate_free_plan(current_user)
        current_user.subscription_provider = None
        current_user.subscription_id = None
        db.session.commit()
        flash('Assinatura cancelada. Sua conta continua ativa no plano Free.', 'success')
    except Exception as e:
        current_app.logger.exception('Falha ao cancelar assinatura localmente: %s', e)
        flash('Falha ao cancelar assinatura.', 'danger')
    return redirect(url_for('main.billing'))

@main.route('/account/close', methods=['GET'])
@login_required
def account_close():
    if current_user.role != 'admin':
        abort(403)
    return render_template('account_close.html')

@main.route('/dashboard', methods=['GET'])
@login_required
def dashboard():
    if current_user.role != 'admin':
        abort(403)
    # Minimal agenda dashboard context to avoid errors if data is missing
    try:
        date_str = request.args.get('data')
        data = datetime.strptime(date_str, '%Y-%m-%d').date() if date_str else datetime.today().date()
    except Exception:
        data = datetime.today().date()
    professional_id = request.args.get('professional_id', type=int)
    status = request.args.get('status', default='ativos')
    profissionais = Professional.query.filter_by(admin_id=current_user.id, is_active=True).all()
    servicos = Service.query.filter_by(admin_id=current_user.id).all()
    locations = Location.query.filter_by(admin_id=current_user.id).all()
    # Busca agendamentos do banco de dados
    query = Appointment.query.options(joinedload(Appointment.professional), joinedload(Appointment.service), joinedload(Appointment.customer), joinedload(Appointment.location)).join(Professional).filter(Professional.admin_id == current_user.id)
    query = query.filter(func.date(Appointment.appointment_time) == data)
    if professional_id:
        query = query.filter(Appointment.professional_id == professional_id)
    if status == 'ativos':
        query = query.filter(Appointment.ativo == True)
    elif status == 'cancelados':
        query = query.filter(Appointment.ativo == False)
    agendamentos = query.order_by(Appointment.appointment_time.asc()).all()
    for ag in agendamentos:
        if ag.service and ag.service.price is not None:
            ag.service_price = float(ag.service.price)
        else:
            ag.service_price = 0.0

        ag.last_paid_for_service = 0.0
        if ag.customer and ag.service:
            last_same = Appointment.query.join(Professional).filter(
                Appointment.customer_id == ag.customer_id,
                Appointment.service_id == ag.service_id,
                Appointment.id != ag.id,
                Appointment.valor_real != None,
                Appointment.appointment_time < ag.appointment_time,
                Professional.admin_id == current_user.id
            ).order_by(Appointment.appointment_time.desc()).first()
            if last_same and last_same.valor_real is not None:
                ag.last_paid_for_service = float(last_same.valor_real)

    # Adiciona timedelta ao contexto para o template
    monthly_booking_count = _monthly_booking_count(current_user.id) if is_free(current_user) else None
    return render_template('dashboard_agenda.html', data=data, professional_id=professional_id,
                           status=status, profissionais=profissionais, servicos=servicos,
                           locations=locations, agendamentos=agendamentos, timedelta=timedelta,
                           monthly_booking_count=monthly_booking_count,
                           monthly_booking_limit=FREE_MONTHLY_BOOKING_LIMIT)

@main.route('/dashboard/clientes', methods=['GET'])
@login_required
def dashboard_clients():
    if current_user.role != 'admin':
        abort(403)

    search = (request.args.get('search') or '').strip()
    order_by = request.args.get('order_by', 'last_appointment')
    order_dir = request.args.get('order_dir', 'desc')

    customers_query = Customer.query.options(
        joinedload(Customer.appointments).joinedload(Appointment.professional),
        joinedload(Customer.appointments).joinedload(Appointment.service)
    ).filter(Customer.admins.any(id=current_user.id))

    if search:
        customers_query = customers_query.filter(or_(
            Customer.name.ilike(f'%{search}%'),
            Customer.phone.ilike(f'%{search}%'),
            Customer.email.ilike(f'%{search}%')
        ))

    customers = customers_query.all()

    def build_meta(customer):
        customer_appointments = [a for a in customer.appointments if a.professional and a.professional.admin_id == current_user.id]
        last_appt = max(customer_appointments, key=lambda a: a.appointment_time) if customer_appointments else None
        last_appt_dt = last_appt.appointment_time if last_appt else None
        return {
            'customer': customer,
            'total_appointments': len(customer_appointments),
            'last_appointment': last_appt,
            'last_appointment_datetime': last_appt_dt,
            'last_appointment_date': last_appt_dt.strftime('%d/%m/%Y') if last_appt_dt else None,
            'last_appointment_time': last_appt_dt.strftime('%H:%M') if last_appt_dt else None,
            'total_spent': sum(float(a.valor_real or 0) for a in customer_appointments if a.valor_real),
        }

    customers_meta = [build_meta(c) for c in customers]
    if order_by == 'name':
        customers_meta.sort(key=lambda item: item['customer'].name.lower(), reverse=(order_dir == 'desc'))
    else:
        customers_meta.sort(key=lambda item: (item['last_appointment_datetime'] or datetime.min), reverse=(order_dir == 'desc'))

    return render_template('dashboard_clients.html', customers_meta=customers_meta, search=search,
                           order_by=order_by, order_dir=order_dir)

@main.route('/dashboard/clientes/<int:customer_id>', methods=['GET'])
@login_required
def dashboard_cliente_history(customer_id):
    if current_user.role != 'admin':
        abort(403)

    customer = Customer.query.get_or_404(customer_id)
    has_access = Appointment.query.join(Professional).filter(
        Appointment.customer_id == customer.id,
        Professional.admin_id == current_user.id
    ).first()
    if not has_access:
        abort(404)

    appointments = Appointment.query.options(
        joinedload(Appointment.professional),
        joinedload(Appointment.service),
        joinedload(Appointment.location)
    ).join(Professional).filter(
        Appointment.customer_id == customer.id,
        Professional.admin_id == current_user.id
    ).order_by(Appointment.appointment_time.desc()).all()

    total_spent = sum(float(a.valor_real or 0) for a in appointments if a.valor_real)
    last_appointment = appointments[0] if appointments else None

    return render_template('dashboard_customer_history.html', customer=customer,
                           appointments=appointments, total_spent=total_spent,
                           last_appointment=last_appointment)

# Rota para cancelar agendamento pelo dashboard (mantida após dashboard)
@main.route('/dashboard/cancelar_agendamento/<int:agendamento_id>', methods=['POST'])
@login_required
def dashboard_cancelar_agendamento(agendamento_id):
    agendamento = Appointment.query.join(Professional).filter(Appointment.id == agendamento_id, Professional.admin_id == current_user.id).first_or_404()
    agendamento.ativo = False
    db.session.commit()

    cancel_pending_whatsapp_reminders(agendamento.id)
    schedule_cancelation_message(agendamento)

    # Criar notificação de cancelamento
    customer_name = agendamento.customer.name if agendamento.customer else "Bloqueio"
    service_name = agendamento.service.name if agendamento.service else "horário"
    message = f"Cancelamento: {customer_name} para {service_name} de {agendamento.appointment_time.strftime('%d/%m %H:%M')}."
    create_notification(current_user.id, message, related_id=agendamento.id, related_type='cancellation')

    flash('Agendamento cancelado com sucesso.', 'success')
    # Redireciona para o dashboard na mesma data
    date_str = agendamento.appointment_time.strftime('%Y-%m-%d')
    return redirect(url_for('main.dashboard', data=date_str))

@main.route('/dashboard/concluir_agendamento/<int:agendamento_id>', methods=['POST'])
@login_required
def dashboard_concluir_agendamento(agendamento_id):
    agendamento = Appointment.query.join(Professional).filter(
        Appointment.id == agendamento_id,
        Professional.admin_id == current_user.id
    ).first_or_404()

    if not agendamento.ativo:
        flash('Não é possível concluir um agendamento cancelado.', 'warning')
        return redirect(url_for('main.dashboard', data=agendamento.appointment_time.strftime('%Y-%m-%d')))

    if request.form.get('realizado') != 'on':
        flash('Confirme que o atendimento foi realizado para concluir o agendamento.', 'warning')
        return redirect(url_for('main.dashboard', data=agendamento.appointment_time.strftime('%Y-%m-%d')))

    valor_real_raw = (request.form.get('valor_real') or '').strip().replace(',', '.')
    if not valor_real_raw:
        flash('Informe o valor real do atendimento.', 'warning')
        return redirect(url_for('main.dashboard', data=agendamento.appointment_time.strftime('%Y-%m-%d')))

    try:
        valor_real = Decimal(valor_real_raw)
    except Exception:
        flash('Valor inválido. Use apenas números e, se necessário, separador decimal.', 'warning')
        return redirect(url_for('main.dashboard', data=agendamento.appointment_time.strftime('%Y-%m-%d')))

    forma_pagamento = (request.form.get('forma_pagamento') or '').strip()
    agendamento.concluido = True
    agendamento.valor_real = valor_real
    agendamento.forma_pagamento = forma_pagamento or None
    db.session.commit()

    customer_name = agendamento.customer.name if agendamento.customer else 'Bloqueio'
    service_name = agendamento.service.name if agendamento.service else 'horário'
    message = f"Atendimento concluído: {customer_name} para {service_name} de {agendamento.appointment_time.strftime('%d/%m %H:%M')} - R${valor_real:.2f}."
    create_notification(current_user.id, message, related_id=agendamento.id, related_type='appointment')

    flash('Agendamento concluído e valor registrado.', 'success')
    return redirect(url_for('main.dashboard', data=agendamento.appointment_time.strftime('%Y-%m-%d')))

@main.route('/dashboard/relatorios', methods=['GET'])
@login_required
def dashboard_relatorios():
    if current_user.role != 'admin':
        abort(403)
    if is_free(current_user):
        abort(403)

    period = request.args.get('period', 'hoje')
    offset = request.args.get('offset', type=int, default=0)
    today = datetime.today().date()

    def month_start(year, month):
        return datetime(year, month, 1).date()

    def month_end(year, month):
        next_month = month + 1
        next_year = year
        if next_month > 12:
            next_month = 1
            next_year += 1
        return (datetime(next_year, next_month, 1) - timedelta(days=1)).date()

    if period == 'semana':
        target = today + timedelta(weeks=offset)
        start = target - timedelta(days=target.weekday())
        end = start + timedelta(days=6)
        period_label = f"Semana de {start.strftime('%d/%m')} a {end.strftime('%d/%m')}"
    elif period == 'mes':
        current_year = today.year
        current_month = today.month + offset
        year_offset = (current_month - 1) // 12
        month = ((current_month - 1) % 12) + 1
        year = current_year + year_offset
        start = month_start(year, month)
        end = month_end(year, month)
        period_label = f"Mês de {start.strftime('%m/%Y')}"
    else:
        target = today + timedelta(days=offset)
        start = target
        end = target
        period_label = target.strftime('%d/%m/%Y')

    query = Appointment.query.options(
        joinedload(Appointment.service),
        joinedload(Appointment.professional)
    ).join(Professional).filter(
        Professional.admin_id == current_user.id,
        func.date(Appointment.appointment_time) >= start,
        func.date(Appointment.appointment_time) <= end
    )

    appointments = query.order_by(Appointment.appointment_time.asc()).all()
    total = len(appointments)
    cancelados = sum(1 for a in appointments if not a.ativo)
    concluidos = sum(1 for a in appointments if a.concluido)
    pendentes = sum(1 for a in appointments if a.ativo and not a.concluido)
    faturado = sum(float(a.valor_real) if a.valor_real is not None else float(a.service.price) if a.service else 0 for a in appointments if a.concluido)
    previsto_concluidos = sum(float(a.valor_real) if a.valor_real is not None else float(a.service.price) if a.service else 0 for a in appointments if a.concluido)
    previsto_pendentes = sum(float(a.service.price) if a.service else 0 for a in appointments if a.ativo and not a.concluido)

    prev_offset = offset - 1
    next_offset = offset + 1

    return render_template('dashboard_relatorios.html', period=period, period_label=period_label,
                           offset=offset, prev_offset=prev_offset, next_offset=next_offset,
                           total=total, cancelados=cancelados, concluidos=concluidos,
                           pendentes=pendentes, faturado=faturado,
                           previsto_concluidos=previsto_concluidos,
                           previsto_pendentes=previsto_pendentes,
                           start=start, end=end)

# Rota para retornar horários disponíveis (slots) para agendamento
@main.route('/dashboard/available_times', methods=['GET'])
@login_required
def dashboard_available_times():
    if current_user.role != 'admin':
        abort(403)
    professional_id = request.args.get('professional_id', type=int)
    service_id = request.args.get('service_id', type=int)
    date_str = request.args.get('date')
    location_id = request.args.get('location_id', type=int)
    if not (professional_id and service_id and date_str):
        return jsonify({'ok': False, 'error': 'missing_parameters'}), 400
    professional = Professional.query.filter_by(
        id=professional_id,
        admin_id=current_user.id,
        is_active=True,
    ).first()
    service = Service.query.filter_by(id=service_id, admin_id=current_user.id).first()
    if not professional or not service:
        return jsonify({'ok': False, 'error': 'not_found'}), 404
    try:
        date = datetime.strptime(date_str, '%Y-%m-%d').date()
    except Exception:
        return jsonify({'ok': False, 'error': 'invalid_date'}), 400
    duration = service.duration
    # Gera slots com passo igual à duração do menor serviço do profissional
    # (ex: se menor serviço for 30min, os slots serão de 30 em 30)
    weekday = date.weekday()
    # Determina o passo dos slots (menor duração entre os serviços vinculados ao profissional)
    try:
        min_service_dur = db.session.query(func.min(Service.duration)) \
            .join(service_professional, Service.id == service_professional.c.service_id) \
            .filter(service_professional.c.professional_id == professional.id,
                    Service.admin_id == current_user.id).scalar()
    except Exception:
        min_service_dur = None
    slot_step = int(min_service_dur) if min_service_dur else int(duration)
    if slot_step <= 0:
        slot_step = int(duration)
    # Gera slots entre o horário de início e fim do profissional/local
    # Busca janelas do profissional
    schedules = ProfessionalSchedule.query.filter_by(professional_id=professional.id, weekday=weekday).all()
    # Se plano BASIC e location_id, busca janelas do local
    loc_schedules = []
    if is_basic(current_user) and location_id:
        # inclui janelas regulares do weekday e também eventos com data única para a data selecionada
        loc_schedules = LocationSchedule.query.filter(
            LocationSchedule.location_id == location_id,
            or_(LocationSchedule.weekday == weekday,
                and_(LocationSchedule.is_event == True, LocationSchedule.event_date == date))
        ).all()
    # Se profissional sem janela, usar do Local em BASIC
    if not schedules and loc_schedules:
        class S: pass
        schedules = []
        for lsch in loc_schedules:
            s = S()
            s.start_time = lsch.start_time
            s.end_time = lsch.end_time
            s.break_start = lsch.break_start
            s.break_end = lsch.break_end
            schedules.append(s)
    slots = []
    for sch in schedules:
        start_dt = datetime.combine(date, sch.start_time)
        end_dt = datetime.combine(date, sch.end_time)
        current = start_dt
        while current + timedelta(minutes=duration) <= end_dt:
            # Verifica se está em pausa
            in_break = False
            if sch.break_start and sch.break_end:
                bs = datetime.combine(date, sch.break_start)
                be = datetime.combine(date, sch.break_end)
                if current < be and (current + timedelta(minutes=duration)) > bs:
                    in_break = True
            # Verifica se slot está disponível
            if not in_break and _is_slot_available(professional, current, duration, current_user, location_id):
                slots.append(current.strftime('%H:%M'))
            current += timedelta(minutes=slot_step)
    return jsonify({'ok': True, 'slots': slots})


@main.route('/dashboard/services_for', methods=['GET'])
@login_required
def dashboard_services_for():
    """Return services filtered by current plan and selections.
    - BASIC: filter by location_id if provided
    - PRO/ADVANCED: filter by professional_id if provided
    """
    if current_user.role != 'admin':
        abort(403)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    q = Service.query.filter_by(admin_id=current_user.id)
    if is_basic(current_user):
        if location_id:
            q = q.join(Service.locations).filter(Location.id == location_id)
    else:
        if professional_id:
            q = q.join(service_professional, Service.id == service_professional.c.service_id) \
                 .filter(service_professional.c.professional_id == professional_id)
    services = q.order_by(Service.name.asc()).all()
    return jsonify({'ok': True, 'services': [{
        'id': s.id,
        'name': s.name,
        'duration': s.duration,
        'photo': s.photo if s.photo and str(s.photo).startswith(('http://', 'https://')) else (url_for('static', filename=str(s.photo).replace('\\', '/').lstrip('/').removeprefix('static/')) if s.photo else None)
    } for s in services]})

@main.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    flash('Você saiu da conta.', 'success')
    return redirect(url_for('main.login'))


@main.route('/api/customers/search', methods=['GET'])
@login_required
def api_customers_search():
    if current_user.role != 'admin':
        abort(403)
    q = (request.args.get('q') or '').strip()
    if not q:
        return jsonify({'ok': True, 'results': []})
    # Busca clientes vinculados a este admin por nome ou telefone
    results = Customer.query.join(Customer.admins) \
        .filter(User.id == current_user.id) \
        .filter(or_(Customer.name.ilike(f'%{q}%'), Customer.phone.ilike(f'%{q}%'))) \
        .order_by(Customer.name.asc()).limit(8).all()
    return jsonify({'ok': True, 'results': [{'id': c.id, 'name': c.name, 'phone': c.phone} for c in results]})

@main.route('/professionals', endpoint='professionals_list', methods=['GET'])
@login_required
def professionals_list():
    if current_user.role != 'admin':
        abort(403)
    pros = Professional.query.filter_by(admin_id=current_user.id).all()
    limit = _professional_limit(current_user)
    return render_template(
        'professionals_list.html',
        professionals=pros,
        back_url=url_for('main.dashboard'),
        can_add_professional=limit is None or len(pros) < limit,
        plan_is_free=is_free(current_user),
    )

@main.route('/professionals/<int:professional_id>/activate', methods=['POST'])
@login_required
def activate_professional(professional_id):
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    professional = Professional.query.filter_by(
        id=professional_id,
        admin_id=current_user.id,
    ).first_or_404()
    if not professional.is_active:
        limit = _professional_limit(current_user)
        active_count = Professional.query.filter_by(
            admin_id=current_user.id,
            is_active=True,
        ).count()
        if is_free(current_user):
            Professional.query.filter_by(admin_id=current_user.id).update(
                {Professional.is_active: False},
                synchronize_session=False,
            )
        elif limit is not None and active_count >= limit:
            flash(f'Limite de profissionais do seu plano atingido ({limit}).', 'warning')
            return redirect(url_for('main.professionals_list'))
        professional.is_active = True
        db.session.commit()
        flash('Profissional ativado na agenda.', 'success')
    return redirect(url_for('main.professionals_list'))

@main.route('/services', endpoint='services_list', methods=['GET'])
@login_required
def services_list():
    if current_user.role != 'admin':
        abort(403)
    services = Service.query.options(joinedload(Service.professionals), joinedload(Service.locations)).filter_by(admin_id=current_user.id).all()
    return render_template('services_list.html', services=services)

@main.route('/dashboard/botoes', methods=['GET', 'POST'])
@login_required
def dashboard_botoes():
    if current_user.role != 'admin':
        abort(403)
    buttons = SalonButton.query.filter_by(admin_id=current_user.id).order_by(SalonButton.sort_order.asc(), SalonButton.id.asc()).all()
    ptypes = [
        {'type': 'whatsapp', 'label': 'WhatsApp'},
        {'type': 'location', 'label': 'Localização'},
        {'type': 'ebook', 'label': 'Ebook'},
        {'type': 'social', 'label': 'Redes sociais'},
    ]
    if request.method == 'POST':
        button_type = (request.form.get('button_type') or '').strip()
        valid_types = {'whatsapp', 'location', 'ebook', 'social'}
        if button_type not in valid_types:
            flash('Tipo de botão inválido.', 'danger')
            return redirect(url_for('main.dashboard_botoes'))

        existing = SalonButton.query.filter_by(admin_id=current_user.id, button_type=button_type).first()
        title = (request.form.get('title') or '').strip() or (existing.title if existing else SalonButton.preset_title(button_type))
        description = (request.form.get('description') or '').strip()
        is_active = request.form.get('is_active') == 'on'
        phone = (request.form.get('phone') or '').strip()
        address = (request.form.get('address') or '').strip()
        url = (request.form.get('url') or '').strip()
        sort_order = request.form.get('sort_order', type=int) or (existing.sort_order if existing else (len(buttons) + 1))

        if button_type == 'whatsapp' and not phone:
            flash('Informe o número de telefone para o botão de WhatsApp.', 'danger')
            return redirect(url_for('main.dashboard_botoes'))
        if button_type == 'location' and not address:
            flash('Informe o endereço para o botão de localização.', 'danger')
            return redirect(url_for('main.dashboard_botoes'))
        if button_type in ('ebook', 'social') and not url:
            flash('Informe o link do botão.', 'danger')
            return redirect(url_for('main.dashboard_botoes'))

        if existing:
            existing.title = title
            existing.description = description
            existing.is_active = is_active
            existing.sort_order = sort_order
            existing.phone = phone if button_type == 'whatsapp' else None
            existing.address = address if button_type == 'location' else None
            existing.url = url if button_type in ('ebook', 'social') else None
            db.session.commit()
            flash('Botão atualizado com sucesso.', 'success')
        else:
            button = SalonButton(
                admin_id=current_user.id,
                button_type=button_type,
                title=title,
                description=description,
                is_active=is_active,
                sort_order=sort_order,
                phone=phone if button_type == 'whatsapp' else None,
                address=address if button_type == 'location' else None,
                url=url if button_type in ('ebook', 'social') else None,
            )
            db.session.add(button)
            db.session.commit()
            flash('Botão adicionado com sucesso.', 'success')
        return redirect(url_for('main.dashboard_botoes'))

    return render_template('dashboard_botoes.html', buttons=buttons, preset_types=ptypes)

@main.route('/dashboard/botoes/<int:button_id>/toggle', methods=['POST'])
@login_required
def dashboard_botoes_toggle(button_id):
    if current_user.role != 'admin':
        abort(403)
    button = SalonButton.query.filter_by(id=button_id, admin_id=current_user.id).first_or_404()
    button.is_active = not button.is_active
    db.session.commit()
    flash('Status do botão atualizado.', 'success')
    return redirect(url_for('main.dashboard_botoes'))

@main.route('/dashboard/botoes/<int:button_id>/delete', methods=['POST'])
@login_required
def dashboard_botoes_delete(button_id):
    if current_user.role != 'admin':
        abort(403)
    button = SalonButton.query.filter_by(id=button_id, admin_id=current_user.id).first_or_404()
    db.session.delete(button)
    db.session.commit()
    flash('Botão removido.', 'success')
    return redirect(url_for('main.dashboard_botoes'))

# Rota para editar serviço
@main.route('/services/<int:service_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_service(service_id):
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    service = Service.query.filter_by(id=service_id, admin_id=current_user.id).first_or_404()
    pros = Professional.query.filter_by(admin_id=current_user.id).all()
    locs = Location.query.filter_by(admin_id=current_user.id).all()
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        duration = request.form.get('duration', type=int)
        price = request.form.get('price', type=float)
        if not (name and duration and price is not None):
            flash('Preencha nome, duração e preço.', 'danger')
            return render_template('edit_service.html', service=service, professionals=pros, locations=locs)
        service.name = name
        service.duration = duration
        service.price = price
        photo = request.files.get('photo')
        if photo and photo.filename:
            try:
                result = cloudinary.uploader.upload(
                    photo,
                    folder="service_photos",
                    public_id=f"service_{current_user.id}_{service.id}",
                    overwrite=True,
                    transformation=[
                        {"width": 240, "height": 240, "crop": "fill", "gravity": "auto"},
                        {"quality": "auto:good"},
                        {"fetch_format": "auto"}
                    ]
                )
                service.photo = result['secure_url']
            except Exception as e:
                current_app.logger.exception('Falha ao salvar foto do serviço: %s', e)
                flash('Não foi possível salvar a foto do serviço.', 'danger')
        # Atualizar profissionais
        pro_ids = request.form.getlist('professional_ids')
        service.professionals = Professional.query.filter(Professional.id.in_(pro_ids), Professional.admin_id==current_user.id).all() if pro_ids else []
        # Atualizar locais
        loc_ids = request.form.getlist('location_ids')
        service.locations = Location.query.filter(Location.id.in_(loc_ids), Location.admin_id==current_user.id).all() if loc_ids else []
        db.session.commit()
        flash('Serviço atualizado com sucesso.', 'success')
        return redirect(url_for('main.services_list'))
    return render_template('edit_service.html', service=service, professionals=pros, locations=locs)

# Rota para confirmar exclusão de serviço
@main.route('/services/<int:service_id>/delete', methods=['GET', 'POST'])
@login_required
def confirm_delete_service(service_id):
    if current_user.role != 'admin':
        abort(403)
    service = Service.query.filter_by(id=service_id, admin_id=current_user.id).first_or_404()
    if request.method == 'POST':
        db.session.delete(service)
        db.session.commit()
        flash('Serviço excluído com sucesso.', 'success')
        return redirect(url_for('main.services_list'))
    return render_template('confirm_delete_service.html', service=service)


@main.route('/locations', endpoint='locations_list', methods=['GET'])
@login_required
def locations_list():
    if current_user.role != 'admin':
        abort(403)
    locs = Location.query.options(joinedload(Location.schedules)).filter_by(admin_id=current_user.id).all()
    return render_template('locations_list.html', locations=locs)

# Nova rota para editar local
@main.route('/locations/<int:location_id>/edit', endpoint='edit_location', methods=['GET', 'POST'])
@login_required
def edit_location(location_id):
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    loc = Location.query.filter_by(id=location_id, admin_id=current_user.id).first_or_404()
    # Adiciona os horários do local para o template
    horarios = {h.weekday: h for h in LocationSchedule.query.filter_by(location_id=loc.id).all()}
    # Lista de dias da semana para o template
    dias = ['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom']
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        if not name:
            flash('Nome do local é obrigatório.', 'danger')
            return redirect(request.url)
        loc.name = name
        # Processa todos os 7 índices; aceita tanto dias regulares quanto eventos (is_event + event_date)
        existing = { h.weekday: h for h in LocationSchedule.query.filter_by(location_id=loc.id).all() }
        new_weekdays = set()
        for i in range(7):
            # Valores do formulário
            checked = request.form.getlist('workdays')
            is_workday = str(i) in checked
            start_val = (request.form.get(f'start_{i}') or '').strip()
            end_val = (request.form.get(f'end_{i}') or '').strip()
            bstart_val = (request.form.get(f'break_start_{i}') or '').strip()
            bend_val = (request.form.get(f'break_end_{i}') or '').strip()
            is_event_checked = (request.form.get(f'is_event_{i}') or '') == 'on'
            event_date_val = (request.form.get(f'event_date_{i}') or '').strip()

            # Se marcado como evento único, precisamos ter event_date e horários
            if is_event_checked and event_date_val and start_val and end_val:
                try:
                    st = datetime.strptime(start_val, '%H:%M').time()
                    en = datetime.strptime(end_val, '%H:%M').time()
                    bs = datetime.strptime(bstart_val, '%H:%M').time() if bstart_val else None
                    be = datetime.strptime(bend_val, '%H:%M').time() if bend_val else None
                    ed = datetime.strptime(event_date_val, '%Y-%m-%d').date()
                except Exception:
                    continue
                new_weekdays.add(i)
                if i in existing:
                    existing[i].start_time = st
                    existing[i].end_time = en
                    existing[i].break_start = bs
                    existing[i].break_end = be
                    existing[i].is_event = True
                    existing[i].event_date = ed
                else:
                    db.session.add(LocationSchedule(
                        location_id=loc.id,
                        weekday=i,
                        start_time=st,
                        end_time=en,
                        break_start=bs,
                        break_end=be,
                        is_event=True,
                        event_date=ed
                    ))
            # Se dia de semana normal
            elif is_workday and start_val and end_val:
                try:
                    st = datetime.strptime(start_val, '%H:%M').time()
                    en = datetime.strptime(end_val, '%H:%M').time()
                    bs = datetime.strptime(bstart_val, '%H:%M').time() if bstart_val else None
                    be = datetime.strptime(bend_val, '%H:%M').time() if bend_val else None
                except Exception:
                    continue
                new_weekdays.add(i)
                if i in existing:
                    existing[i].start_time = st
                    existing[i].end_time = en
                    existing[i].break_start = bs
                    existing[i].break_end = be
                    existing[i].is_event = False
                    existing[i].event_date = None
                else:
                    db.session.add(LocationSchedule(
                        location_id=loc.id,
                        weekday=i,
                        start_time=st,
                        end_time=en,
                        break_start=bs,
                        break_end=be,
                        is_event=False,
                        event_date=None
                    ))

        # Remove horários existentes que não foram resubmetidos
        for i, sched in existing.items():
            if i not in new_weekdays:
                db.session.delete(sched)
        db.session.commit()
        flash('Local atualizado com sucesso.', 'success')
        return redirect(url_for('main.locations_list'))
    return render_template(
        'edit_location.html',
        location=loc,
        horarios=horarios,
        dias=dias
    )
    
@main.route('/professionals/add', endpoint='add_professional', methods=['GET','POST'])
@login_required
def add_professional():
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        if not name:
            flash('Nome do profissional é obrigatório.', 'danger')
            return redirect(url_for('main.add_professional'))
        limit = _professional_limit(current_user)
        if limit is not None:
            count = Professional.query.filter_by(admin_id=current_user.id).count()
            if count >= limit:
                flash(f'Limite de profissionais do seu plano atingido ({limit}). Atualize seu plano para adicionar mais.', 'warning')
                return redirect(url_for('main.professionals_list'))
        # Cria profissional
        prof = Professional(name=name, admin_id=current_user.id, is_active=True)
        db.session.add(prof)
        db.session.flush()  # garante prof.id para criar horários

        # Salva dias/horários de trabalho se enviados
        try:
            workdays = set(int(x) for x in request.form.getlist('workdays'))
        except Exception:
            workdays = set()
        for i in workdays:
            start_val = (request.form.get(f'start_{i}') or '').strip()
            end_val = (request.form.get(f'end_{i}') or '').strip()
            bstart_val = (request.form.get(f'break_start_{i}') or '').strip()
            bend_val = (request.form.get(f'break_end_{i}') or '').strip()
            if not (start_val and end_val):
                # Ignora dias marcados sem início/fim
                continue
            try:
                st = datetime.strptime(start_val, '%H:%M').time()
                en = datetime.strptime(end_val, '%H:%M').time()
                bs = datetime.strptime(bstart_val, '%H:%M').time() if bstart_val else None
                be = datetime.strptime(bend_val, '%H:%M').time() if bend_val else None
            except Exception:
                # Se algum horário for inválido, pula silenciosamente
                continue
            db.session.add(ProfessionalSchedule(professional_id=prof.id, weekday=i, start_time=st, end_time=en, break_start=bs, break_end=be))

        db.session.commit()
        flash('Profissional adicionado.', 'success')
        return redirect(url_for('main.professionals_list'))
    return render_template('add_professional.html', back_url=url_for('main.professionals_list'))


@main.route('/services/add', endpoint='add_service', methods=['GET','POST'])
@login_required
def add_service():
    if current_user.role != 'admin':
        abort(403)
    redir = _require_account_active_for_modifications()
    if redir:
        return redir
    pros = get_professionals(current_user)
    locs = Location.query.filter_by(admin_id=current_user.id).all()
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        duration = request.form.get('duration', type=int)
        price = request.form.get('price', type=float)
        if not (name and duration and price is not None):
            flash('Preencha nome, duração e preço.', 'danger')
            return render_template('add_service.html', professionals=pros, locations=locs)
        service = Service(name=name, duration=duration, price=price, admin_id=current_user.id)
        # Profissionais
        pro_ids = request.form.getlist('professional_ids')
        service.professionals = Professional.query.filter(Professional.id.in_(pro_ids), Professional.admin_id==current_user.id).all() if pro_ids else []
        # Locais
        loc_ids = request.form.getlist('location_ids')
        service.locations = Location.query.filter(Location.id.in_(loc_ids), Location.admin_id==current_user.id).all() if loc_ids else []
        db.session.add(service)
        db.session.commit()
        photo = request.files.get('photo')
        if photo and photo.filename:
            try:
                result = cloudinary.uploader.upload(
                    photo,
                    folder="service_photos",
                    public_id=f"service_{current_user.id}_{service.id}",
                    overwrite=True,
                    transformation=[
                        {"width": 240, "height": 240, "crop": "fill", "gravity": "auto"},
                        {"quality": "auto:good"},
                        {"fetch_format": "auto"}
                    ]
                )
                service.photo = result['secure_url']
                db.session.commit()
            except Exception as e:
                current_app.logger.exception('Falha ao salvar foto do serviço: %s', e)
                flash('Não foi possível salvar a foto do serviço.', 'danger')
        flash('Serviço adicionado com sucesso.', 'success')
        return redirect(url_for('main.services_list'))
    return render_template('add_service.html', professionals=pros, locations=locs)

PLAN_PRICES = {
    'pro': Decimal('19.90'),
}

def _mp_access_token() -> str:
    token = os.getenv('MERCADO_PAGO_ACCESS_TOKEN', '').strip()
    if not token:
        raise RuntimeError('MERCADO_PAGO_ACCESS_TOKEN não configurado')
    return token

def _mp_payer_email(user) -> str:
    token = os.getenv('MERCADO_PAGO_ACCESS_TOKEN', '').strip()
    test_payer = os.getenv('MERCADO_PAGO_TEST_PAYER', '').strip()
    # Se estamos em sandbox (token de teste) e foi informado um comprador de teste, usar ele
    if token.startswith('TEST-') and test_payer:
        return test_payer
    return user.email

def _mp_create_preapproval(user, plan_key: str, amount: Decimal):
    import requests
    payload = {
        "reason": f"Assinatura Plano {plan_key.capitalize()}",
        "auto_recurring": {
            "frequency": 1,
            "frequency_type": "months",
            "transaction_amount": float(amount),
            "currency_id": "BRL"
        },
        # prefixo do blueprint 'main'
        "back_url": url_for('main.billing_success', _external=True),
        "payer_email": _mp_payer_email(user),
    }
    headers = {
        'Authorization': f'Bearer {_mp_access_token()}',
        'Content-Type': 'application/json',
        'X-Idempotency-Key': f"preapproval-{user.id}-{plan_key}-{datetime.utcnow().timestamp()}",
    }
    resp = requests.post('https://api.mercadopago.com/preapproval', json=payload, headers=headers, timeout=20)
    if resp.status_code >= 300:
        current_app.logger.error(f"Falha ao criar preapproval no MP: {resp.status_code} {resp.text}")
        raise RuntimeError(f"MP preapproval error: {resp.status_code} {resp.text}")
    return resp.json()

def _mp_get_preapproval(preapproval_id: str) -> dict:
    """Fetch preapproval by id from Mercado Pago."""
    headers = {
        'Authorization': f'Bearer {_mp_access_token()}',
        'Content-Type': 'application/json',
    }
    url = f'https://api.mercadopago.com/preapproval/{preapproval_id}'
    resp = requests.get(url, headers=headers, timeout=20)
    if resp.status_code >= 300:
        current_app.logger.error(f"Falha ao obter preapproval no MP: {resp.status_code} {resp.text}")
        raise RuntimeError(f"MP get preapproval error: {resp.status_code} {resp.text}")
    return resp.json()

def _apply_preapproval_to_user(user: User, preapproval_data: dict) -> None:
    """Update local user subscription fields based on Mercado Pago preapproval payload."""
    status = (preapproval_data.get('status') or '').lower()
    auto_rec = preapproval_data.get('auto_recurring') or {}
    next_payment_date = auto_rec.get('next_payment_date')
    # Map MP status to our status
    # IMPORTANT: Do not downgrade or set to 'pending' during checkout; only update on effective states
    if status in ('authorized', 'active', 'approved'):
        user.subscription_status = 'active'
        # Update user's plan based on preapproval reason if available (ensures plan changes only after activation)
        reason = (preapproval_data.get('reason') or '').lower()
        # Expected: "Assinatura Plano Basic/Pro/Advanced"
        if 'advanced' in reason or 'avançado' in reason or 'avancado' in reason:
            user.plan = 'advanced'
        elif 'pro' in reason:
            user.plan = 'pro'
        elif 'basic' in reason or 'básico' in reason or 'basico' in reason:
            user.plan = 'basic'
        # else: keep current plan (e.g., trial) if reason not parseable
    elif status in ('paused', 'cancelled', 'canceled'):
        user.canceled_at = datetime.now()
        _activate_free_plan(user)
    elif status in ('expired',):
        user.canceled_at = datetime.now()
        _activate_free_plan(user)
    else:
        # Unknown/transient status (e.g., pending): do not alter current subscription_status
        pass
    # Persist provider/id just in case
    user.subscription_provider = 'mercadopago'
    if preapproval_data.get('id'):
        user.subscription_id = preapproval_data['id']
    # Parse next period end if available
    if next_payment_date:
        try:
            # Handle ISO8601 with Z
            iso = str(next_payment_date).replace('Z', '+00:00')
            dt = datetime.fromisoformat(iso)
            # store naive datetime in local time if needed
            if dt.tzinfo is not None:
                dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
            user.current_period_end_at = dt
        except Exception:
            current_app.logger.warning('Não foi possível interpretar next_payment_date: %s', next_payment_date)

def _mp_cancel_preapproval(preapproval_id: str) -> dict:
    """Cancel a preapproval (subscription) on Mercado Pago."""
    headers = {
        'Authorization': f'Bearer {_mp_access_token()}',
        'Content-Type': 'application/json',
    }
    url = f'https://api.mercadopago.com/preapproval/{preapproval_id}'
    payload = {"status": "cancelled"}
    resp = requests.put(url, json=payload, headers=headers, timeout=20)
    if resp.status_code >= 300:
        current_app.logger.error(f"Falha ao cancelar preapproval no MP: {resp.status_code} {resp.text}")
        raise RuntimeError(f"MP cancel preapproval error: {resp.status_code} {resp.text}")
    return resp.json()

# Trocar @app.post por decorator do blueprint:
@main.route('/subscriptions/create', methods=['POST'])
@login_required
def subscriptions_create():
    try:
        plan_key = request.form.get('plan') or (current_user.plan if current_user.plan in PLAN_PRICES else 'pro')
        if plan_key not in PLAN_PRICES:
            flash('Plano inválido.', 'error')
            return redirect(url_for('main.billing'))
        amount = PLAN_PRICES[plan_key]

        preapproval = _mp_create_preapproval(current_user, plan_key, amount)
        init_point = preapproval.get('init_point') or preapproval.get('sandbox_init_point')
        if not init_point:
            flash('Falha ao iniciar assinatura no Mercado Pago. Tente novamente.', 'error')
            return redirect(url_for('main.billing'))

        current_user.subscription_provider = 'mercadopago'
        current_user.subscription_id = preapproval.get('id')
        # Do NOT change subscription_status/plan here; keep access as-is until confirmation
        db.session.commit()

        return redirect(init_point)
    except RuntimeError as e:
        msg = str(e)
        if 'Cannot pay an amount lower than' in msg:
            msg = 'O valor da assinatura deve be de pelo menos R$ 0,50. Já estamos usando os preços reais do plano.'
        elif 'MERCADO_PAGO_ACCESS_TOKEN' in msg:
            msg = 'Token do Mercado Pago não configurado no servidor.'
        elif 'test' in msg.lower() and 'payer' in msg.lower():
            msg = 'No sandbox, use um comprador de teste (MERCADO_PAGO_TEST_PAYER) diferente do vendedor.'
        current_app.logger.error(f'Falha ao iniciar assinatura: {msg}')
        flash(f'Falha ao iniciar assinatura no Mercado Pago. {msg}', 'danger')
        return redirect(url_for('main.billing'))

@main.route('/dbtest')
def dbtest():
    try:
        count = db.session.query(User).count()
        return f"Conexão OK! Usuários cadastrados: {count}"
    except Exception as e:
        return f"Erro na conexão: {e}", 500


# ==========================
# Admin: profissionais (editar/excluir) e locais (adicionar)
# ==========================

@main.route('/professionals/<int:professional_id>/edit', methods=['GET', 'POST'])
@login_required
def edit_professional(professional_id):
    if current_user.role != 'admin':
        abort(403)
    prof = Professional.query.filter_by(id=professional_id, admin_id=current_user.id).first_or_404()
    dias = ['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom']
    # Mapa weekday -> schedule
    horarios = {h.weekday: h for h in ProfessionalSchedule.query.filter_by(professional_id=prof.id).all()}
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        if not name:
            flash('Nome é obrigatório.', 'danger')
            return render_template('edit_professional.html', professional=prof, dias=dias, horarios=horarios)
        prof.name = name
        # Atualiza horários
        workdays = set(int(x) for x in request.form.getlist('workdays'))

        def parse_work_time(value):
            value = (value or '').strip()
            if not value:
                return None
            for time_format in ('%H:%M', '%H:%M:%S'):
                try:
                    return datetime.strptime(value, time_format).time()
                except ValueError:
                    pass
            raise ValueError('invalid_time')

        parsed_schedules = {}
        dias = ['Segunda', 'Terça', 'Quarta', 'Quinta', 'Sexta', 'Sábado', 'Domingo']
        for weekday in workdays:
            start_val = (request.form.get(f'start_{weekday}') or '').strip()
            end_val = (request.form.get(f'end_{weekday}') or '').strip()
            bstart_val = (request.form.get(f'break_start_{weekday}') or '').strip()
            bend_val = (request.form.get(f'break_end_{weekday}') or '').strip()
            if not (start_val and end_val):
                flash(f'Informe início e fim para {dias[weekday]}.', 'danger')
                return render_template('edit_professional.html', professional=prof, dias=['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'], horarios=horarios)
            try:
                start_time = parse_work_time(start_val)
                end_time = parse_work_time(end_val)
                break_start = parse_work_time(bstart_val)
                break_end = parse_work_time(bend_val)
            except ValueError:
                flash(f'Horário inválido em {dias[weekday]}.', 'danger')
                return render_template('edit_professional.html', professional=prof, dias=['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'], horarios=horarios)
            if end_time <= start_time:
                flash(f'O fim deve ser depois do início em {dias[weekday]}.', 'danger')
                return render_template('edit_professional.html', professional=prof, dias=['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'], horarios=horarios)
            if (break_start is None) != (break_end is None):
                flash(f'Informe o início e o fim do intervalo em {dias[weekday]}.', 'danger')
                return render_template('edit_professional.html', professional=prof, dias=['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'], horarios=horarios)
            if break_start is not None:
                if break_end <= break_start:
                    flash(f'O fim do intervalo deve ser depois do início em {dias[weekday]}.', 'danger')
                    return render_template('edit_professional.html', professional=prof, dias=['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'], horarios=horarios)
                if break_start < start_time or break_end > end_time:
                    flash(f'O intervalo deve estar dentro do horário de trabalho em {dias[weekday]}.', 'danger')
                    return render_template('edit_professional.html', professional=prof, dias=['Seg', 'Ter', 'Qua', 'Qui', 'Sex', 'Sáb', 'Dom'], horarios=horarios)
            parsed_schedules[weekday] = (start_time, end_time, break_start, break_end)

        # Remove dias que não estão selecionados
        for wd, sch in list(horarios.items()):
            if wd not in workdays:
                db.session.delete(sch)
                horarios.pop(wd, None)
        # Cria/atualiza selecionados
        for i, (start_time, end_time, break_start, break_end) in parsed_schedules.items():
            sch = horarios.get(i)
            if not sch:
                sch = ProfessionalSchedule(professional_id=prof.id, weekday=i, start_time=start_time, end_time=end_time, break_start=break_start, break_end=break_end)
                db.session.add(sch)
                horarios[i] = sch
            else:
                sch.start_time = start_time
                sch.end_time = end_time
                sch.break_start = break_start
                sch.break_end = break_end
        db.session.commit()
        flash('Profissional atualizado com sucesso.', 'success')
        return redirect(url_for('main.professionals_list'))
    return render_template('edit_professional.html', professional=prof, dias=dias, horarios=horarios)


@main.route('/professionals/<int:professional_id>/delete', methods=['GET', 'POST'])
@login_required
def confirm_delete_professional(professional_id):
    if current_user.role != 'admin':
        abort(403)
    prof = Professional.query.filter_by(id=professional_id, admin_id=current_user.id).first_or_404()
    if request.method == 'POST':
        # Exclui agendamentos e horários ligados a este profissional
        Appointment.query.filter_by(professional_id=prof.id).delete(synchronize_session=False)
        ProfessionalSchedule.query.filter_by(professional_id=prof.id).delete(synchronize_session=False)
        db.session.delete(prof)
        db.session.commit()
        flash('Profissional excluído com sucesso.', 'success')
        return redirect(url_for('main.professionals_list'))
    return render_template('confirm_delete_professional.html', professional=prof)


@main.route('/locations/add', methods=['GET', 'POST'])
@login_required
def add_location():
    if current_user.role != 'admin':
        abort(403)
    if request.method == 'POST':
        name = (request.form.get('name') or '').strip()
        if not name:
            flash('Nome do local é obrigatório.', 'danger')
            return render_template('add_location.html')
        loc = Location(name=name, admin_id=current_user.id)
        db.session.add(loc)
        db.session.flush()  # obtém loc.id antes de commit
        workdays = set(int(x) for x in request.form.getlist('workdays'))
        for i in workdays:
            start_val = (request.form.get(f'start_{i}') or '').strip()
            end_val = (request.form.get(f'end_{i}') or '').strip()
            bstart_val = (request.form.get(f'break_start_{i}') or '').strip()
            bend_val = (request.form.get(f'break_end_{i}') or '').strip()
            if not (start_val and end_val):
                continue
            try:
                st = datetime.strptime(start_val, '%H:%M').time()
                en = datetime.strptime(end_val, '%H:%M').time()
                bs = datetime.strptime(bstart_val, '%H:%M').time() if bstart_val else None
                be = datetime.strptime(bend_val, '%H:%M').time() if bend_val else None
            except Exception:
                continue
            db.session.add(LocationSchedule(location_id=loc.id, weekday=i, start_time=st, end_time=en, break_start=bs, break_end=be))
        db.session.commit()
        flash('Local adicionado com sucesso.', 'success')
        return redirect(url_for('main.locations_list'))
    return render_template('add_location.html')


# ==========================
# Fluxo do cliente (páginas do salão)
# ==========================

def _require_customer_auth(salao_slug):
    if not getattr(g, 'customer_id', None):
        return redirect(url_for('main.login_phone_screen', salao_slug=salao_slug))
    return None


@main.route('/<salao_slug>')
def salao_home(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    salon_buttons = SalonButton.query.filter_by(admin_id=admin.id, is_active=True).order_by(SalonButton.sort_order.asc(), SalonButton.id.asc()).all()
    return render_template('salao_home.html', admin=admin, salon_buttons=salon_buttons)


@main.route('/<salao_slug>/opcoes')
def cliente_opcoes(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    customer = Customer.query.get(g.customer_id)
    if customer and not customer.email:
        return redirect(url_for('main.cliente_add_email', salao_slug=salao_slug))
    has_locations = Location.query.filter_by(admin_id=admin.id).count() > 0
    return render_template('cliente_opcoes.html', salao_slug=salao_slug, has_locations=has_locations)


@main.route('/<salao_slug>/local', methods=['GET', 'POST'])
def salao_local(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    if request.method == 'POST':
        location_id = request.form.get('location_id', type=int)
        if location_id:
            return redirect(url_for('main.salao_servico', salao_slug=salao_slug, location_id=location_id))
    locs = Location.query.filter_by(admin_id=admin.id).all()
    return render_template('cliente_local.html', locations=locs, salao_slug=salao_slug, back_url=url_for('main.cliente_opcoes', salao_slug=salao_slug))


@main.route('/<salao_slug>/servico', methods=['GET', 'POST'])
def salao_servico(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    location_id = request.args.get('location_id', type=int)
    q = Service.query.filter_by(admin_id=admin.id)
    if is_basic(admin) and location_id:
        q = q.join(Service.locations).filter(Location.id == location_id)
    services = q.order_by(Service.name.asc()).all()
    if request.method == 'POST':
        service_id = request.form.get('service_id', type=int)
        if service_id:
            return redirect(url_for('main.cliente_profissional', salao_slug=salao_slug, service_id=service_id, location_id=location_id))
    back_url = url_for('main.salao_local', salao_slug=salao_slug) if Location.query.filter_by(admin_id=admin.id).count() > 0 else url_for('main.cliente_opcoes', salao_slug=salao_slug)
    return render_template('cliente_servico.html', services=services, salao_slug=salao_slug, back_url=back_url)


@main.route('/<salao_slug>/profissional', methods=['GET', 'POST'], endpoint='cliente_profissional')
def cliente_profissional_route(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    service_id = request.args.get('service_id', type=int)
    location_id = request.args.get('location_id', type=int)
    pros = Professional.query.join(service_professional, Professional.id == service_professional.c.professional_id)
    pros = pros.filter(
        service_professional.c.service_id == service_id,
        Professional.admin_id == admin.id,
        Professional.is_active.is_(True),
    ).all()
    # fallback: se nenhum associado, lista todos do admin
    if not pros:
        pros = Professional.query.filter_by(admin_id=admin.id, is_active=True).all()
    if request.method == 'POST':
        pid = request.form.get('professional_id', type=int)
        if pid:
            return redirect(url_for('main.cliente_periodo', salao_slug=salao_slug, service_id=service_id, professional_id=pid, location_id=location_id))
    back_url = url_for('main.salao_servico', salao_slug=salao_slug, location_id=location_id) if is_basic(admin) and location_id else url_for('main.salao_servico', salao_slug=salao_slug)
    return render_template('cliente_profissional.html', professionals=pros, salao_slug=salao_slug, back_url=back_url)


@main.route('/<salao_slug>/periodo', methods=['GET', 'POST'])
def cliente_periodo(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    service_id = request.args.get('service_id', type=int)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    if request.method == 'POST':
        period = request.form.get('period')
        if period in ('manha', 'tarde', 'noite'):
            return redirect(url_for('main.cliente_data', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, period=period))
    back_url = url_for('main.cliente_profissional', salao_slug=salao_slug, service_id=service_id, location_id=location_id)
    return render_template('cliente_periodo.html', salao_slug=salao_slug, back_url=back_url)


def _period_range(period: str | None):
    # retorna (start_hour, end_hour) inclusivo de início, exclusivo de fim
    if period == 'manha':
        return (8, 12)
    if period == 'tarde':
        return (12, 18)
    if period == 'noite':
        return (18, 22)
    if period == 'dia':
        return (8, 22)
    return (8, 22)


def _booking_combined_date_time_enabled() -> bool:
    """Feature flag para experimentar a UX de calendário + horários numa mesma tela.
    Ative localmente com: BOOKING_COMBINED_DATE_TIME=true
    """
    value = os.environ.get('BOOKING_COMBINED_DATE_TIME', 'false')
    return str(value).strip().lower() in {'1', 'true', 'yes', 'on'}


def _customer_day_slots(admin: User, service: Service, prof: Professional, location_id: int | None, selected_date: date, period: str | None):
    start_h, end_h = _period_range(period or 'manha')
    slots = []
    cur = datetime.combine(selected_date, datetime.strptime(f"{start_h:02d}:00", '%H:%M').time())
    end_dt = datetime.combine(selected_date, datetime.strptime(f"{end_h:02d}:00", '%H:%M').time())
    while cur + timedelta(minutes=service.duration) <= end_dt:
        if _is_slot_available(prof, cur, service.duration, admin, location_id):
            slots.append(cur.strftime('%H:%M'))
        cur += timedelta(minutes=15)
    return slots


@main.route('/<salao_slug>/data', methods=['GET', 'POST'])
def cliente_data(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    service_id = request.args.get('service_id', type=int)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    period = request.args.get('period')
    service = Service.query.filter_by(id=service_id, admin_id=admin.id).first_or_404()
    prof = Professional.query.filter_by(id=professional_id, admin_id=admin.id, is_active=True).first_or_404()
    start_h, end_h = _period_range(period)
    today = datetime.today().date()
    days = []
    for i in range(0, 30):
        d = today + timedelta(days=i)
        cur = datetime.combine(d, datetime.strptime(f"{start_h:02d}:00", '%H:%M').time())
        end_dt = datetime.combine(d, datetime.strptime(f"{end_h:02d}:00", '%H:%M').time())
        ok = False
        while cur + timedelta(minutes=service.duration) <= end_dt:
            if _is_slot_available(prof, cur, service.duration, admin, location_id):
                ok = True
                break
            cur += timedelta(minutes=15)
        if ok:
            days.append(d)

    selected_date = None
    if request.method == 'POST':
        date_str = request.form.get('date')
        try:
            selected_date = datetime.strptime(date_str, '%Y-%m-%d').date() if date_str else None
        except Exception:
            selected_date = None
        if selected_date:
            if _booking_combined_date_time_enabled():
                return redirect(url_for('main.cliente_data', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, period=period, date=selected_date.strftime('%Y-%m-%d')))
            return redirect(url_for('main.cliente_horario', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, period=period, date=selected_date.strftime('%Y-%m-%d')))
    if request.args.get('date'):
        try:
            selected_date = datetime.strptime(request.args.get('date'), '%Y-%m-%d').date()
        except Exception:
            selected_date = None

    slots = []
    if selected_date and _booking_combined_date_time_enabled():
        slots = _customer_day_slots(admin, service, prof, location_id, selected_date, period)

    back_url = url_for('main.cliente_periodo', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id)
    return render_template(
        'cliente_data.html',
        days=days,
        slots=slots,
        selected_date=selected_date,
        salao_slug=salao_slug,
        service_id=service_id,
        professional_id=professional_id,
        location_id=location_id,
        period=period,
        back_url=back_url,
        combined_booking_ux=_booking_combined_date_time_enabled(),
    )


@main.route('/<salao_slug>/horario', methods=['GET', 'POST'])
def cliente_horario(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    service_id = request.args.get('service_id', type=int)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    period = request.args.get('period')
    date_str = request.args.get('date')
    service = Service.query.filter_by(id=service_id, admin_id=admin.id).first_or_404()
    prof = Professional.query.filter_by(id=professional_id, admin_id=admin.id, is_active=True).first_or_404()
    try:
        d = datetime.strptime(date_str, '%Y-%m-%d').date()
    except Exception:
        return redirect(url_for('main.cliente_data', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, period=period))
    start_h, end_h = _period_range(period)
    # gera slots de 15min dentro do período
    slots = []
    cur = datetime.combine(d, datetime.strptime(f"{start_h:02d}:00", '%H:%M').time())
    end_dt = datetime.combine(d, datetime.strptime(f"{end_h:02d}:00", '%H:%M').time())
    while cur + timedelta(minutes=service.duration) <= end_dt:
        if _is_slot_available(prof, cur, service.duration, admin, location_id):
            slots.append(cur.strftime('%H:%M'))
        cur += timedelta(minutes=15)
    if request.method == 'POST':
        horario = request.form.get('horario')
        if horario:
            return redirect(url_for('main.confirmar_agendamento', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, date=d.strftime('%Y-%m-%d'), horario=horario))
    back_url = url_for('main.cliente_data', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, period=period)
    return render_template('cliente_horario.html', slots=slots, salao_slug=salao_slug, back_url=back_url)


@main.route('/<salao_slug>/confirmar', methods=['GET', 'POST'])
def confirmar_agendamento(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    service_id = request.args.get('service_id', type=int)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    date_str = request.args.get('date')
    horario = request.args.get('horario')
    service = Service.query.filter_by(id=service_id, admin_id=admin.id).first_or_404()
    professional = Professional.query.filter_by(id=professional_id, admin_id=admin.id, is_active=True).first_or_404()
    try:
        appt_dt = datetime.strptime(f"{date_str} {horario}", '%Y-%m-%d %H:%M')
    except Exception:
        return redirect(url_for('main.cliente_horario', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, date=date_str))
    if request.method == 'POST':
        # cria customer a partir do cookie
        cust_id = getattr(g, 'customer_id', None)
        cust = Customer.query.get(cust_id) if cust_id else None
        if not cust:
            return redirect(url_for('main.login_phone_screen', salao_slug=salao_slug))
        if not _is_slot_available(professional, appt_dt, service.duration, admin, location_id):
            flash('O horário selecionado não está mais disponível.', 'warning')
            return redirect(url_for('main.cliente_horario', salao_slug=salao_slug, service_id=service_id, professional_id=professional_id, location_id=location_id, date=date_str))
        if not _reserve_free_booking_slot(admin):
            return render_template('booking_limit_reached.html')
        appt = Appointment(customer_id=cust.id, professional_id=professional.id, service_id=service.id, location_id=location_id, appointment_time=appt_dt, ativo=True)
        db.session.add(appt)
        db.session.commit()
        enqueue_whatsapp_reminders_for_appointment(appt)

    # Criar notificação para o admin do salão
    message = f"Novo agendamento de {cust.name} para {service.name} em {appt_dt.strftime('%d/%m %H:%M')}."
    create_notification(admin.id, message, related_id=appt.id, related_type='appointment')

    return render_template('agendamento_sucesso.html', salao_slug=salao_slug)
    data_fmt = appt_dt.strftime('%d/%m/%Y')
    hora_fmt = appt_dt.strftime('%H:%M')
    return render_template('confirmar_agendamento.html', service=service, professional=professional, data=data_fmt, horario=hora_fmt)


@main.route('/<salao_slug>/meus-agendamentos')
def meus_agendamentos_cliente(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    now = datetime.now()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    cust_id = getattr(g, 'customer_id', None)
    if not cust_id:
        return redirect(url_for('main.login_phone_screen', salao_slug=salao_slug))
    # Seleciona agendamentos deste cliente com profissionais do admin
    ags = Appointment.query.join(Professional).filter(
        Appointment.customer_id == cust_id,
        Professional.admin_id == admin.id,
        Appointment.ativo == True
    ).options(joinedload(Appointment.service), joinedload(Appointment.professional), joinedload(Appointment.location)).order_by(Appointment.appointment_time.asc()).all()
    return render_template('meus_agendamentos_cliente.html', agendamentos=ags, salao_slug=salao_slug, now=now)


@main.route('/<salao_slug>/cancelar/<int:agendamento_id>', methods=['POST'])
def cancelar_agendamento_cliente(salao_slug, agendamento_id):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    redir = _require_customer_auth(salao_slug)
    if redir:
        return redir
    cust_id = getattr(g, 'customer_id', None)
    ag = Appointment.query.join(Professional).filter(
        Appointment.id == agendamento_id,
        Appointment.customer_id == cust_id,
        Professional.admin_id == admin.id
    ).first_or_404()
    ag.ativo = False
    db.session.commit()
    cancel_pending_whatsapp_reminders(ag.id)

    # Criar notificação para o admin do salão
    message = f"Cancelamento por cliente: {ag.customer.name} para {ag.service.name} de {ag.appointment_time.strftime('%d/%m %H:%M')}."
    create_notification(admin.id, message, related_id=ag.id, related_type='cancellation')

    flash('Agendamento cancelado.', 'success')
    return redirect(url_for('main.meus_agendamentos_cliente', salao_slug=salao_slug))


# ==========================
# Wizard de Agendamento (Single Page)
# ==========================

@main.route('/<salao_slug>/agendamento-wizard')
def cliente_agendamento_wizard(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    return redirect(url_for('main.salao_home', salao_slug=salao_slug))


# ==========================
# API Endpoints for Wizard
# ==========================

@main.route('/api/<salao_slug>/services')
def api_get_services(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        return jsonify({'error': 'Not found'}), 404
    location_id = request.args.get('location_id', type=int)
    q = Service.query.filter_by(admin_id=admin.id)
    if is_basic(admin) and location_id:
        q = q.join(Service.locations).filter(Location.id == location_id)
    services = q.order_by(Service.name.asc()).all()
    return jsonify({
        'services': [{
            'id': s.id,
            'name': s.name,
            'duration': s.duration,
            'price': str(s.price),
            'photo': s.photo if s.photo and str(s.photo).startswith(('http://', 'https://')) else (url_for('static', filename=str(s.photo).replace('\\', '/').lstrip('/').removeprefix('static/')) if s.photo else None)
        } for s in services]
    })


@main.route('/api/<salao_slug>/professionals')
def api_get_professionals(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        return jsonify({'error': 'Not found'}), 404
    service_id = request.args.get('service_id', type=int)
    pros = Professional.query.join(service_professional, Professional.id == service_professional.c.professional_id)
    pros = pros.filter(
        service_professional.c.service_id == service_id,
        Professional.admin_id == admin.id,
        Professional.is_active.is_(True),
    ).all()
    # fallback: se nenhum associado, lista todos do admin
    if not pros:
        pros = Professional.query.filter_by(admin_id=admin.id, is_active=True).all()
    return jsonify({
        'professionals': [{'id': p.id, 'name': p.name} for p in pros]
    })


@main.route('/api/<salao_slug>/dates')
def api_get_dates(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        return jsonify({'error': 'Not found'}), 404
    service_id = request.args.get('service_id', type=int)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    period = request.args.get('period')

    service = Service.query.filter_by(id=service_id, admin_id=admin.id).first()
    prof = Professional.query.filter_by(id=professional_id, admin_id=admin.id, is_active=True).first()
    if not service or not prof:
        return jsonify({'dates': []})

    start_h, end_h = _period_range(period or 'dia')
    days = []
    today = datetime.today().date()
    for i in range(0, 30):
        d = today + timedelta(days=i)
        cur = datetime.combine(d, datetime.strptime(f"{start_h:02d}:00", '%H:%M').time())
        end_dt = datetime.combine(d, datetime.strptime(f"{end_h:02d}:00", '%H:%M').time())
        ok = False
        while cur + timedelta(minutes=service.duration) <= end_dt:
            if _is_slot_available(prof, cur, service.duration, admin, location_id):
                ok = True
                break
            cur += timedelta(minutes=15)
        if ok:
            days.append({
                'value': d.strftime('%Y-%m-%d'),
                'formatted': f"{dias[d.weekday()]}, {d.day:02d} de {meses[d.month-1]}",
                'label': dias[d.weekday()].capitalize(),
                'day': str(d.day).zfill(2),
                'month': meses[d.month-1].capitalize(),
            })
    return jsonify({'dates': days})


@main.route('/api/<salao_slug>/times')
def api_get_times(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        return jsonify({'error': 'Not found'}), 404
    service_id = request.args.get('service_id', type=int)
    professional_id = request.args.get('professional_id', type=int)
    location_id = request.args.get('location_id', type=int)
    period = request.args.get('period')
    date_str = request.args.get('date')

    service = Service.query.filter_by(id=service_id, admin_id=admin.id).first()
    prof = Professional.query.filter_by(id=professional_id, admin_id=admin.id, is_active=True).first()
    if not service or not prof:
        return jsonify({'times': []})

    try:
        d = datetime.strptime(date_str, '%Y-%m-%d').date()
    except Exception:
        return jsonify({'times': []})
    BUFFER_MINUTES = 30
    tz = pytz.timezone('America/Sao_Paulo')
    now = datetime.now(tz).replace(tzinfo=None)
    now_with_buffer = now + timedelta(minutes=BUFFER_MINUTES)
    start_h, end_h = _period_range(period or 'dia')
    slots = []
    cur = datetime.combine(d, datetime.strptime(f"{start_h:02d}:00", '%H:%M').time())
    end_dt = datetime.combine(d, datetime.strptime(f"{end_h:02d}:00", '%H:%M').time())

    while cur + timedelta(minutes=service.duration) <= end_dt:
        if d == now.date() and cur < now_with_buffer:
            cur += timedelta(minutes=15)
            continue
        if _is_slot_available(prof, cur, service.duration, admin, location_id):
            slots.append(cur.strftime('%H:%M'))
        cur += timedelta(minutes=15)
    return jsonify({'times': slots})


@main.route('/api/<salao_slug>/confirmar', methods=['POST'])
def api_confirm_appointment(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        return jsonify({'error': 'Not found'}), 404
    redir = _require_customer_auth(salao_slug)
    if redir:
        return jsonify({'error': 'Authentication required'}), 401
    
    data = request.get_json()
    service_id = data.get('service_id')
    professional_id = data.get('professional_id')
    location_id = data.get('location_id')
    date_str = data.get('date')
    horario = data.get('horario')
    
    service = Service.query.filter_by(id=service_id, admin_id=admin.id).first()
    professional = Professional.query.filter_by(id=professional_id, admin_id=admin.id, is_active=True).first()
    if not service or not professional:
        return jsonify({'error': 'Invalid data'}), 400
    
    try:
        appt_dt = datetime.strptime(f"{date_str} {horario}", '%Y-%m-%d %H:%M')
    except Exception:
        return jsonify({'error': 'Invalid date/time'}), 400
    
    cust_id = getattr(g, 'customer_id', None)
    cust = Customer.query.get(cust_id) if cust_id else None
    if not cust:
        return jsonify({'error': 'Customer not found'}), 401
    
    if not _is_slot_available(professional, appt_dt, service.duration, admin, location_id):
        return jsonify({'error': 'Slot not available'}), 409

    if not _reserve_free_booking_slot(admin):
        return jsonify({'error': 'O salão atingiu o limite mensal de 30 agendamentos do plano Free.'}), 429
    
    appt = Appointment(
        customer_id=cust.id,
        professional_id=professional.id,
        service_id=service.id,
        location_id=location_id,
        appointment_time=appt_dt,
        ativo=True
    )
    db.session.add(appt)
    db.session.commit()
    enqueue_whatsapp_reminders_for_appointment(appt)

    # Criar notificação para o admin do salão
    message = f"Novo agendamento de {cust.name} para {service.name} em {appt_dt.strftime('%d/%m %H:%M')}."
    create_notification(admin.id, message, related_id=appt.id, related_type='appointment')

    return jsonify({'success': True})


@main.route('/<salao_slug>/agendamento-sucesso')
def agendamento_sucesso(salao_slug):
    admin = User.query.filter_by(username=salao_slug, role='admin').first_or_404()
    if not _public_link_allowed(admin):
        abort(404)
    
    return render_template('agendamento_sucesso.html', salao_slug=salao_slug)
    
def create_notification(user_id, message, related_id=None, related_type=None):
    """Helper para criar uma notificação para um usuário."""
    try:
        notification = Notification(
            user_id=user_id,
            message=message,
            related_id=related_id,
            related_type=related_type
        )
        db.session.add(notification)
        db.session.commit()
        
        # Enviar push notification se o usuário tiver token FCM
        send_push_notification(user_id, message)
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Erro ao criar notificação: {e}")

def send_push_notification(user_id, message):
    """Envia push notification via Firebase Cloud Messaging."""
    try:
        user = User.query.get(user_id)
        if not user:
            current_app.logger.warning(f"Usuário {user_id} não encontrado")
            return

        if not user.fcm_token:
            current_app.logger.info(f"Usuário {user.id} não tem fcm_token registrado")
            return

        current_app.logger.info(f"Preparando push para usuário {user.id} com token: {user.fcm_token[:20]}...")

        # Criar mensagem FCM
        fcm_message = messaging.Message(
            notification=messaging.Notification(
                title="Poraqui - Novo Agendamento",
                body=message,
            ),
            token=user.fcm_token,
        )

        # Enviar mensagem
        response = messaging.send(fcm_message)
        current_app.logger.info(f"Push notification enviado com sucesso. ID: {response}")
    except Exception as e:
        current_app.logger.error(f"Erro ao enviar push notification para usuário {user_id}: {str(e)}")
        # Não propaga o erro para não quebrar o fluxo de agendamento


@main.route('/internal/whatsapp/process-queue', methods=['POST'])
def internal_whatsapp_process_queue():
    limit = request.args.get('limit', default=20, type=int)
    if limit <= 0:
        limit = 20
    processed = process_whatsapp_queue(limit=limit)
    return jsonify({'ok': True, 'processed': processed})

@main.route('/notifications', methods=['GET'])
@login_required
def get_notifications():
    """Retorna as notificações mais recentes para o usuário logado."""
    if current_user.role != 'admin':
        abort(403)
    
    notifications = Notification.query.filter_by(user_id=current_user.id).order_by(Notification.timestamp.desc()).limit(20).all()
    
    # Opcional: marcar como lidas ao serem visualizadas
    for n in notifications:
         n.read = True
    db.session.commit()

    return jsonify({
        'notifications': [
            {
                'id': n.id,
                'message': n.message,
                'timestamp': n.timestamp.strftime('%d/%m/%Y %H:%M'),
                'read': n.read
            } for n in notifications
        ]
    })

@main.route('/save-fcm-token', methods=['POST'])
@login_required
def save_fcm_token():
    """Salva o FCM token do usuário para push notifications."""
    data = request.get_json()
    token = data.get('token')
    if not token:
        current_app.logger.warning(f"POST /save-fcm-token sem token para usuário {current_user.id}")
        return jsonify({'error': 'Token FCM é obrigatório'}), 400
    
    try:
        current_user.fcm_token = token
        db.session.commit()
        current_app.logger.info(f"FCM token salvo para usuário {current_user.id}: {token[:20]}...")
        return jsonify({'message': 'Token FCM salvo com sucesso'})
    except Exception as e:
        db.session.rollback()
        current_app.logger.error(f"Erro ao salvar FCM token para usuário {current_user.id}: {str(e)}")
        return jsonify({'error': 'Erro ao salvar token'}), 500

@main.route('/admin/login-as/<int:user_id>')
@login_required
def login_as(user_id):
    if current_user.role != 'admin':
        abort(403)

    user = User.query.get_or_404(user_id)

    # guarda o admin atual
    session['admin_id'] = current_user.id

    # entra como o cliente
    login_user(user)

    return redirect(url_for('main.dashboard'))

#Funçao para profesionals
def get_professionals(admin):
    pros = Professional.query.filter_by(admin_id=admin.id, is_active=True).all()

    if not pros and is_basic(admin):
        pros = [ensure_default_professional(admin)]

    return pros
