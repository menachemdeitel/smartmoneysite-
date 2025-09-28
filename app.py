import os
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash
from itsdangerous import URLSafeTimedSerializer
from datetime import datetime, timedelta
import smtplib, uuid, pyotp

app = Flask(__name__, static_folder='static', template_folder='templates')
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev-secret-key')
app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///smart_money.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
TOKEN_SALT = os.environ.get('TOKEN_SALT', 'password-reset-salt')

db = SQLAlchemy(app)
ts = URLSafeTimedSerializer(app.config['SECRET_KEY'])

# --- Models ---
class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(200), nullable=False)
    role = db.Column(db.String(20), default='user')
    totp_secret = db.Column(db.String(32), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def check_password(self, pwd):
        return check_password_hash(self.password_hash, pwd)

    def set_password(self, pwd):
        self.password_hash = generate_password_hash(pwd)

    def enable_2fa(self):
        if not self.totp_secret:
            self.totp_secret = pyotp.random_base32()

class Budget(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    name = db.Column(db.String(120))
    amount = db.Column(db.Float)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Score(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    game = db.Column(db.String(80))
    score = db.Column(db.Float)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class Share(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    token = db.Column(db.String(120), unique=True, nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    content = db.Column(db.Text)
    expires_at = db.Column(db.DateTime, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

# --- Ensure DB exists on startup ---
with app.app_context():
    db.create_all()

# --- Helpers ---
def get_lang():
    return session.get('lang', 'he')

@app.route('/set_language/<lang>')
def set_language(lang):
    if lang not in ['he', 'en', 'ru']:
        lang = 'he'
    session['lang'] = lang
    return redirect(request.referrer or url_for('home'))

# --- Routes ---
@app.route('/')
def home():
    return render_template('home.html', lang=get_lang())

@app.route('/register', methods=['GET', 'POST'])
def register():
    lang = get_lang()
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip()
        pwd = request.form.get('password', '')
        if not (username and email and pwd):
            flash('Fill all fields' if lang == 'en' else 'מלא את כל השדות' if lang == 'he' else 'Заполните все поля')
            return redirect(url_for('register'))
        if User.query.filter((User.username == username) | (User.email == email)).first():
            flash('User exists' if lang == 'en' else 'שם משתמש קיים' if lang == 'he' else 'Пользователь уже существует')
            return redirect(url_for('register'))
        u = User(username=username, email=email)
        u.set_password(pwd)
        db.session.add(u)
        db.session.commit()
        session['user_id'] = u.id
        flash('Registered' if lang == 'en' else 'נרשמת בהצלחה' if lang == 'he' else 'Регистрация успешна')
        return redirect(url_for('dashboard'))
    return render_template('register.html', lang=lang)

@app.route('/login', methods=['GET', 'POST'])
def login():
    lang = get_lang()
    if request.method == 'POST':
        username = request.form.get('username', '')
        pwd = request.form.get('password', '')
        user = User.query.filter((User.username == username) | (User.email == username)).first()
        if not user or not user.check_password(pwd):
            flash('Invalid credentials' if lang == 'en' else 'שם משתמש/סיסמה שגויים' if lang == 'he' else 'Неверные данные')
            return redirect(url_for('login'))
        if user.totp_secret:
            session['tmp_user_id'] = user.id
            return redirect(url_for('verify_2fa'))
        session['user_id'] = user.id
        flash('Logged in' if lang == 'en' else 'התחברת בהצלחה' if lang == 'he' else 'Вход выполнен')
        return redirect(url_for('dashboard'))
    return render_template('login.html', lang=lang)

@app.route('/verify_2fa', methods=['GET', 'POST'])
def verify_2fa():
    lang = get_lang()
    tmp = session.get('tmp_user_id')
    if not tmp:
        return redirect(url_for('login'))
    user = User.query.get(tmp)
    if request.method == 'POST':
        code = request.form.get('code', '').strip()
        if user and user.totp_secret and pyotp.TOTP(user.totp_secret).verify(code):
            session['user_id'] = user.id
            session.pop('tmp_user_id', None)
            flash('2FA verified' if lang == 'en' else 'אימות 2FA בוצע' if lang == 'he' else '2FA подтверждён')
            return redirect(url_for('dashboard'))
        flash('Invalid code' if lang == 'en' else 'קוד שגוי' if lang == 'he' else 'Неверный код')
    return render_template('verify_2fa.html', lang=lang)

@app.route('/enable_2fa')
def enable_2fa():
    uid = session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    user = User.query.get(uid)
    user.enable_2fa()
    db.session.commit()
    uri = pyotp.totp.TOTP(user.totp_secret).provisioning_uri(name=user.email, issuer_name='SmartMoney')
    return render_template('enable_2fa.html', lang=get_lang(), uri=uri, secret=user.totp_secret)

@app.route('/logout')
def logout():
    session.pop('user_id', None)
    return redirect(url_for('home'))

@app.route('/dashboard')
def dashboard():
    uid = session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    user = User.query.get(uid)
    budgets = Budget.query.filter_by(user_id=uid).all()
    scores = Score.query.filter_by(user_id=uid).order_by(Score.created_at.desc()).limit(10).all()
    return render_template('dashboard.html', lang=get_lang(), user=user, budgets=budgets, scores=scores)

@app.route('/save_budget', methods=['POST'])
def save_budget():
    uid = session.get('user_id')
    if not uid:
        return jsonify({'ok': False, 'error': 'not logged in'}), 401
    name = request.form.get('name', 'budget')
    try:
        amt = float(request.form.get('amount', 0))
    except:
        amt = 0.0
    b = Budget(user_id=uid, name=name, amount=amt)
    db.session.add(b)
    db.session.commit()
    return jsonify({'ok': True, 'id': b.id})

def send_email(to_email, subject, body):
    host = os.environ.get('SMTP_HOST')
    port = int(os.environ.get('SMTP_PORT', '587'))
    user = os.environ.get('SMTP_USER')
    pwd = os.environ.get('SMTP_PASS')
    if not (host and user and pwd):
        return False, 'SMTP not configured'
    try:
        msg = f"From: {user}\nTo: {to_email}\nSubject: {subject}\n\n{body}"
        s = smtplib.SMTP(host, port, timeout=10)
        s.starttls()
        s.login(user, pwd)
        s.sendmail(user, [to_email], msg)
        s.quit()
        return True, ''
    except Exception as e:
        return False, str(e)

@app.route('/reset_request', methods=['GET', 'POST'])
def reset_request():
    lang = get_lang()
    if request.method == 'POST':
        email = request.form.get('email', '').strip()
        user = User.query.filter_by(email=email).first()
        if user:
            token = ts.dumps(email, salt=TOKEN_SALT)
            link = url_for('reset_with_token', token=token, _external=True)
            ok, err = send_email(email, 'Password reset', f'Use this link to reset your password: {link}')
            flash('Check your email' if lang == 'en' else 'בדוק את המייל' if lang == 'he' else 'Проверьте почту' if ok else f'Email error: {err}')
        else:
            flash('No such email' if lang == 'en' else 'לא נמצא משתמש עם האימייל הזה' if lang == 'he' else 'Пользователь не найден')
        return redirect(url_for('login'))
    return render_template('reset_request.html', lang=lang)

@app.route('/reset/<token>', methods=['GET', 'POST'])
def reset_with_token(token):
    lang = get_lang()
    try:
        email = ts.loads(token, salt=TOKEN_SALT, max_age=3600)
    except:
        flash('Invalid or expired token' if lang == 'en' else 'קישור לא תקין או שפג תוקפו' if lang == 'he' else 'Неверный или просроченный токен')
        return redirect(url_for('login'))
    user = User.query.filter_by(email=email).first()
    if request.method == 'POST':
        pwd = request.form.get('password', '')
        user.set_password(pwd)
        db.session.commit()
        flash('Password updated' if lang == 'en' else 'הסיסמה עודכנה' if lang == 'he' else 'Пароль обновлён')
        return redirect(url_for('login'))
    return render_template('reset_with_token.html', lang=lang)

@app.route('/share_create', methods=['POST'])
def share_create():
    uid = session.get('user_id')
    if not uid:
        return redirect(url_for('login'))
    content = request.form.get('content', '')
    token = str(uuid.uuid4())
    expires_days = int(request.form.get('expires', 7))
    s = Share(token=token, user_id=uid, content=content, expires_at=datetime.utcnow() + timedelta(days=expires_days))
    db.session.add(s)
    db.session.commit()
    link = url_for('share_view', token=token, _external=True)
    flash('Link created' if get_lang() == 'en' else 'נוצר קישור לשיתוף' if get_lang() == 'he' else 'Ссылка создана')
    return redirect(url_for('dashboard'))

@app.route('/share/<token>')
def share_view(token):
    s = Share.query.filter_by(token=token).first_or_404()
    if s.expires_at and s.expires_at < datetime.utcnow():
        abort(404)
    return render_template('share_view.html', content=s.content)

@app.route('/advisor', methods=['GET', 'POST'])
def advisor():
    lang = get_lang()
    advice = None
    if request.method == 'POST':
        income = float(request.form.get('income', 0))
        expenses = float(request.form.get('expenses', 0))
        savings = income - expenses
        ratio = savings / income if income > 0 else 0
        if ratio < 0:
            advice = {'he': 'אתה מוציא יותר ממה שאתה מרוויח — הקט את ההוצאות.', 'en': 'You are spending more than you earn. Cut expenses.', 'ru': 'Вы тратите больше, чем зарабатываете.'}[lang]
        elif ratio < 0.1:
            advice = {'he': 'נסה לחסוך לפחות 10% מההכנסה החודשית.', 'en': 'Try to save at least 10% per month.', 'ru': 'Попробуйте сберегать минимум 10% в месяц.'}[lang]
        elif ratio < 0.3:
            advice = {'he': 'מצוין — אתה חוסך. שקול קרנות אינדקס זולות.', 'en': 'Good — consider low-cost index funds.', 'ru': 'Хорошо — рассмотрите индексные фонды.'}[lang]
        else:
            advice = {'he': 'חוסך מצוין — שקול השקעות ארוכות טווח ופיזור.', 'en': 'Great saver — consider long-term investments and diversification.', 'ru': 'Отлично — подумайте о долгосрочных инвестициях.'}[lang]
    return render_template('advisor.html', lang=lang, advice=advice)

@app.route('/invest_game', methods=['GET', 'POST'])
def invest_game():
    lang = get_lang()
    result = None
    if request.method == 'POST':
        choice = request.form.get('choice')
        import random
        if choice == 'etf':
            score = round(random.uniform(1.05, 1.25), 2)
        elif choice == 'single':
            score = round(random.uniform(0.7, 1.6), 2)
        else:
            score = round(random.uniform(0.4, 2.5), 2)
        uid = session.get('user_id')
        s = Score(user_id=uid, game='invest_game', score=score)
        db.session.add(s)
        db.session.commit()
        result = {'choice': choice, 'score': score}
    top = Score.query.filter_by(game='invest_game').order_by(Score.score.desc()).limit(10).all()
    return render_template('invest_game.html', lang=lang, result=result, top=top)

@app.route('/game_advanced')
def game_advanced():
    return render_template('game_advanced.html', lang=get_lang())

@app.route('/career_game', methods=['GET', 'POST'])
def career_game():
    lang = get_lang()
    summary = None
    if request.method == 'POST':
        prof = request.form.get('profession')
        style = request.form.get('style')
        years = int(request.form.get('years', 10))
        base_salary = {'student': 20000, 'junior': 40000, 'senior': 90000, 'entrepreneur': 60000}.get(prof, 40000)
        growth = {'conservative': 0.02, 'balanced': 0.04, 'aggressive': 0.07}.get(style, 0.04)
        balance = 0
        history = []
        for y in range(1, years + 1):
            income = base_salary * (1 + growth) ** (y - 1)
            expenses = income * {'conservative': 0.7, 'balanced': 0.8, 'aggressive': 0.9}.get(style, 0.8)
            save = income - expenses
            balance += save
            history.append({'year': y, 'income': round(income, 2), 'expenses': round(expenses, 2), 'balance': round(balance, 2)})
        summary = history
    return render_template('career_game.html', lang=lang, summary=summary)

@app.route('/coffee', methods=['GET', 'POST'])
def coffee():
    lang = get_lang()
    result = None
    if request.method == 'POST':
        try:
            price = float(request.form.get('price', 0))
            freq = int(request.form.get('freq', 0))
            result = round(price * freq * 365, 2)
        except:
            result = None
    return render_template('coffee.html', lang=lang, result=result)

@app.route('/loan', methods=['GET', 'POST'])
def loan():
    lang = get_lang()
    payment = None
    if request.method == 'POST':
        try:
            principal = float(request.form.get('principal', 0))
            yearly_rate = float(request.form.get('rate', 0)) / 100
            years = int(request.form.get('years', 1))
            r = yearly_rate / 12
            n = years * 12
            if r == 0:
                payment = principal / n
            else:
                payment = principal * (r * (1 + r) ** n) / ((1 + r) ** n - 1)
        except:
            payment = None
    return render_template('loan.html', lang=lang, payment=payment)

@app.route('/market/<ticker>')
def market_ticker(ticker):
    try:
        import yfinance as yf
        data = yf.Ticker(ticker).history(period='1d')
        price = None
        if not data.empty:
            price = float(data['Close'].iloc[-1])
        return jsonify({'ticker': ticker, 'price': price})
    except Exception as e:
        return jsonify({'error': 'market unavailable', 'detail': str(e)}), 503

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 5000)), debug=True)
