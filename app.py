from flask import Flask, render_template, request, redirect, url_for, session, flash
from flask_mysqldb import MySQL
import MySQLdb.cursors
import bcrypt
import os
from werkzeug.utils import secure_filename
import razorpay
import json
import random
import re
import string
import io
import base64
from PIL import Image, ImageDraw, ImageFont

def validate_email(email):
    return re.match(r"[^@]+@[^@]+\.[^@]+", email)

def validate_phone(phone):
    return phone.isdigit() and len(phone) == 10

def validate_password(password):
    # Minimum 8 characters, at least one uppercase, one lowercase, one number, and one special character
    if len(password) < 8:
        return False
    if not any(char.isupper() for char in password):
        return False
    if not any(char.islower() for char in password):
        return False
    if not any(char.isdigit() for char in password):
        return False
    if not any(not char.isalnum() for char in password):
        return False
    return True


app = Flask(__name__, template_folder='template')
app.secret_key = 'smart_tailoring_secret_key'

# Database Configuration
app.config['MYSQL_HOST'] = 'localhost'
app.config['MYSQL_USER'] = 'root'
app.config['MYSQL_PASSWORD'] = 'Pavii@15'
app.config['MYSQL_DB'] = 'tailordb'

mysql = MySQL(app)

# Razorpay Configuration (Test Keys)
RAZORPAY_KEY_ID = 'rzp_test_SlhGGIqhQW3qhW'
RAZORPAY_KEY_SECRET = 'JkTjJ39QmEIP6p1eiVj2dSgV'
razorpay_client = razorpay.Client(auth=(RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET))

def generate_captcha(c_type='string'):
    if c_type == 'math':
        n1 = random.randint(1, 9)
        n2 = random.randint(1, 9)
        captcha_text = f"{n1} + {n2}"
        session['captcha_answer'] = str(n1 + n2)
    else:
        chars = string.ascii_letters + string.digits
        captcha_text = ''.join(random.choice(chars) for _ in range(5))
        session['captcha_answer'] = captcha_text
    
    # Create Image
    width, height = 150, 50
    image = Image.new('RGB', (width, height), color=(255, 255, 255))
    draw = ImageDraw.Draw(image)
    
    try:
        font = ImageFont.truetype("arial.ttf", 32)
    except:
        font = ImageFont.load_default()

    # Draw text
    draw.text((20, 5), captcha_text, fill=(random.randint(0, 100), 0, random.randint(100, 200)), font=font)
    
    # Add noise
    for _ in range(8):
        draw.line((random.randint(0, width), random.randint(0, height), random.randint(0, width), random.randint(0, height)), 
                  fill=(random.randint(200, 255), random.randint(200, 255), random.randint(200, 255)), width=1)

    buf = io.BytesIO()
    image.save(buf, format='PNG')
    return base64.b64encode(buf.getvalue()).decode('utf-8')

def get_captcha(c_type='string'):
    return generate_captcha(c_type)


# ─────────────────────────────────────────
# HOME
# ─────────────────────────────────────────
@app.route('/')
def index():
    return render_template('index.html')

# ─────────────────────────────────────────
# CUSTOMER REGISTER
# ─────────────────────────────────────────
@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        name     = request.form['name']
        email    = request.form['email']
        phone    = request.form['phone']
        address  = request.form['address']
        password_raw = request.form['password']
        confirm_password = request.form['confirm_password']
        
        # Validation
        if password_raw != confirm_password:
            flash('Passwords do not match!', 'danger')
            return redirect(url_for('register'))
        if not validate_email(email):
            flash('Invalid email format!', 'danger')
            return redirect(url_for('register'))
        if not validate_phone(phone):
            flash('Phone number must be exactly 10 digits!', 'danger')
            return redirect(url_for('register'))
        if not validate_password(password_raw):
            flash('Password must be 8+ chars with Uppercase, Lowercase, Numbers, and Special characters!', 'danger')
            return redirect(url_for('register'))

        password = password_raw.encode('utf-8')
        hashed   = bcrypt.hashpw(password, bcrypt.gensalt())

        # Captcha Validation
        user_captcha = request.form.get('captcha', '')
        if not user_captcha or user_captcha != session.get('captcha_answer'):
            flash('Invalid CAPTCHA! Please try again.', 'danger')
            return redirect(url_for('register'))


        cur = mysql.connection.cursor()
        cur.execute("SELECT * FROM Customer WHERE email = %s", (email,))
        existing = cur.fetchone()
        if existing:
            flash('Email already registered!', 'danger')
            return redirect(url_for('register'))

        cur.execute(
            "INSERT INTO Customer (name, email, phone, address, password) VALUES (%s,%s,%s,%s,%s)",
            (name, email, phone, address, hashed)
        )
        mysql.connection.commit()
        cur.close()
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))
    
    captcha = get_captcha('string')
    return render_template('register.html', captcha=captcha)


# ─────────────────────────────────────────
# CUSTOMER LOGIN
# ─────────────────────────────────────────
@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email    = request.form['email']
        password_raw = request.form['password']

        # Basic format validation
        if not validate_email(email):
            flash('Invalid email format!', 'danger')
            return redirect(url_for('login'))
        
        password = password_raw.encode('utf-8')

        # Captcha Validation
        user_captcha = request.form.get('captcha', '')
        if not user_captcha or user_captcha != session.get('captcha_answer'):
            flash('Invalid CAPTCHA!', 'danger')
            return redirect(url_for('login'))


        cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cur.execute("SELECT * FROM Customer WHERE email = %s", (email,))
        customer = cur.fetchone()
        cur.close()

        if customer:
            stored = customer['password']
            if isinstance(stored, str):
                stored = stored.encode('utf-8')
            # Support both plain text and bcrypt hashed passwords
            try:
                valid = bcrypt.checkpw(password, stored)
            except ValueError:
                # Plain text password in DB
                valid = (password == stored)
            if valid:
                session['loggedin'] = True
                session['id']       = customer['customer_id']
                session['name']     = customer['name']
                session['email']    = customer['email']
                session['role']     = 'customer'
                flash(f"Welcome {customer['name']}!", 'success')
                return redirect(url_for('customer_dashboard'))

        flash('Invalid email or password!', 'danger')
    
    captcha = get_captcha('string')
    return render_template('login.html', captcha=captcha)


# ─────────────────────────────────────────
# ADMIN LOGIN
# ─────────────────────────────────────────
@app.route('/admin/login', methods=['GET', 'POST'])
def admin_login():
    if request.method == 'POST':
        email    = request.form['email']
        password_raw = request.form['password']

        # Basic format validation
        if not validate_email(email):
            flash('Invalid email format!', 'danger')
            return redirect(url_for('admin_login'))
        
        password = password_raw.encode('utf-8')

        # Captcha Validation
        user_captcha = request.form.get('captcha', '')
        if not user_captcha or user_captcha != session.get('captcha_answer'):
            flash('Invalid CAPTCHA!', 'danger')
            return redirect(url_for('admin_login'))


        cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cur.execute("SELECT * FROM Admin WHERE email = %s", (email,))
        admin = cur.fetchone()
        cur.close()
        
        if admin and password == admin['password'].encode('utf-8'):
            session['loggedin']  = True
            session['id']        = admin['admin_id']
            session['name']      = admin['admin_name']
            session['role']      = 'admin'
            flash(f"Welcome Admin {admin['admin_name']}!", 'success')
            return redirect(url_for('admin_dashboard'))
            
        flash('Invalid email or password!', 'danger')
    
    captcha = get_captcha('string')
    return render_template('admin_login.html', captcha=captcha)



@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))

# ─────────────────────────────────────────
# FORGOT PASSWORD (CUSTOMER)
# ─────────────────────────────────────────
@app.route('/forgot-password', methods=['GET', 'POST'])
def forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        phone = request.form['phone']
        password_raw = request.form['new_password']
        
        # Validation
        if not validate_email(email):
            flash('Invalid email format!', 'danger')
            return redirect(url_for('forgot_password'))
        if not validate_phone(phone):
            flash('Phone number must be 10 digits!', 'danger')
            return redirect(url_for('forgot_password'))
        if not validate_password(password_raw):
            flash('Password must be 8+ chars with Uppercase, Lowercase, Numbers, and Special characters!', 'danger')
            return redirect(url_for('forgot_password'))

        new_password = password_raw.encode('utf-8')
        hashed = bcrypt.hashpw(new_password, bcrypt.gensalt())

        cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cur.execute("SELECT * FROM Customer WHERE email = %s AND phone = %s", (email, phone))
        customer = cur.fetchone()

        if customer:
            cur.execute("UPDATE Customer SET password = %s WHERE customer_id = %s", (hashed, customer['customer_id']))
            mysql.connection.commit()
            cur.close()
            flash('Password reset successful! Please login.', 'success')
            return redirect(url_for('login'))
        else:
            cur.close()
            flash('Invalid email or phone number!', 'danger')
            
    return render_template('forgot_password.html')

# ─────────────────────────────────────────
# FORGOT PASSWORD (ADMIN)
# ─────────────────────────────────────────
@app.route('/admin/forgot-password', methods=['GET', 'POST'])
def admin_forgot_password():
    if request.method == 'POST':
        email = request.form['email']
        phone = request.form['phone']
        new_password = request.form['new_password']

        # Validation
        if not validate_email(email):
            flash('Invalid email format!', 'danger')
            return redirect(url_for('admin_forgot_password'))
        if not validate_phone(phone):
            flash('Phone number must be 10 digits!', 'danger')
            return redirect(url_for('admin_forgot_password'))
        if not validate_password(new_password):
            flash('Password must be 8+ chars with Uppercase, Lowercase, Numbers, and Special characters!', 'danger')
            return redirect(url_for('admin_forgot_password'))

        cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cur.execute("SELECT * FROM Admin WHERE email = %s AND phone = %s", (email, phone))
        admin = cur.fetchone()

        if admin:
            cur.execute("UPDATE Admin SET password = %s WHERE admin_id = %s", (new_password, admin['admin_id']))
            mysql.connection.commit()
            cur.close()
            flash('Admin password reset successful!', 'success')
            return redirect(url_for('admin_login'))
        else:
            cur.close()
            flash('Invalid admin email or phone number!', 'danger')
            
    return render_template('admin_forgot_password.html')


# ─────────────────────────────────────────
# CUSTOMER ROUTES
# ─────────────────────────────────────────
@app.route('/customer/dashboard')
def customer_dashboard():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    
    query = request.args.get('search', '').strip()
    category_filter = request.args.get('category', '').strip()
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    
    # 1. Recent Orders and stats
    cur.execute("""
        SELECT o.*, s.service_name, s.price, t.name AS tailor_name
        FROM Orders o
        JOIN Service s ON o.service_id = s.service_id
        JOIN Tailor t ON o.tailor_id = t.tailor_id
        WHERE o.customer_id = %s
        ORDER BY o.order_date DESC LIMIT 5
    """, (session['id'],))
    recent_orders = cur.fetchall()
    
    cur.execute("SELECT COUNT(*) AS total FROM Orders WHERE customer_id = %s", (session['id'],))
    total = cur.fetchone()['total']
    
    cur.execute("SELECT COUNT(*) AS pending FROM Orders WHERE customer_id = %s AND status='Pending'", (session['id'],))
    pending = cur.fetchone()['pending']
    
    # 2. Services with search and category filter
    sql = "SELECT * FROM Service WHERE 1=1"
    params = []
    if query:
        sql += " AND (service_name LIKE %s OR description LIKE %s OR category LIKE %s)"
        params.extend([f"%{query}%", f"%{query}%", f"%{query}%"])
    if category_filter:
        sql += " AND category = %s"
        params.append(category_filter)
    
    sql += " ORDER BY category"
    cur.execute(sql, tuple(params))
    services_list = cur.fetchall()

    for service in services_list:
        if query:
            cur.execute("SELECT * FROM design WHERE service_id = %s AND title LIKE %s", (service['service_id'], f"%{query}%"))
        else:
            cur.execute("SELECT * FROM design WHERE service_id = %s", (service['service_id'],))
        service['designs'] = cur.fetchall()

    # 3. Categorization logic
    cur.execute("SELECT DISTINCT category FROM Service")
    categories = [row['category'] for row in cur.fetchall()]
    priority = ['Shirts', 'Salwars', 'Blouses', 'Gowns', 'Embroidery', 'Alterations']
    
    categorized_services = {}
    for cat in priority:
        items = [s for s in services_list if s['category'] == cat]
        if items: categorized_services[cat] = items
    
    other_cats = sorted(list(set([s['category'] for s in services_list if s['category'] not in priority])))
    for cat in other_cats:
        items = [s for s in services_list if s['category'] == cat]
        if items: categorized_services[cat] = items

    # 4. Fetch Appointments for the table
    cur.execute("""
        SELECT a.*, s.service_name
        FROM Appointmentt a
        JOIN Service s ON a.service_id = s.service_id
        WHERE a.customer_id = %s
        ORDER BY a.appointment_date ASC, a.appointment_time ASC
        LIMIT 5
    """, (session['id'],))
    appointments = cur.fetchall()
    
    cur.close()
    return render_template('customer/dashboard.html',
        recent_orders=recent_orders, total=total, pending=pending, 
        categorized_services=categorized_services, categories=categories,
        appointments=appointments,
        search_query=query, active_category=category_filter)


@app.route('/customer/my-orders')
def my_orders():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("""
        SELECT o.*, s.service_name, d.title AS design_title, d.price AS design_price, t.name AS tailor_name
        FROM Orders o
        JOIN Service s ON o.service_id = s.service_id
        LEFT JOIN design d ON o.design_id = d.design_id
        JOIN Tailor t ON o.tailor_id = t.tailor_id
        WHERE o.customer_id = %s
        ORDER BY o.order_date DESC
    """, (session['id'],))
    orders = cur.fetchall()
    cur.close()
    return render_template('customer/myorders.html', orders=orders)


@app.route('/customer/measurements', methods=['GET', 'POST'])
def measurements():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    if request.method == 'POST':
        chest    = request.form['chest']
        waist    = request.form['waist']
        shoulder = request.form['shoulder']
        length   = request.form['length']
        sleeve   = request.form['sleeve']
        cur.execute("SELECT * FROM Measurement WHERE customer_id = %s", (session['id'],))
        existing = cur.fetchone()
        if existing:
            cur.execute("""
                UPDATE Measurement SET chest=%s, waist=%s, shoulder=%s, length=%s, sleeve=%s
                WHERE customer_id=%s
            """, (chest, waist, shoulder, length, sleeve, session['id']))
        else:
            cur.execute("""
                INSERT INTO Measurement (customer_id, chest, waist, shoulder, length, sleeve)
                VALUES (%s,%s,%s,%s,%s,%s)
            """, (session['id'], chest, waist, shoulder, length, sleeve))
        mysql.connection.commit()
        flash('Measurements saved!', 'success')

    cur.execute("SELECT * FROM Measurement WHERE customer_id = %s", (session['id'],))
    m = cur.fetchone()
    cur.close()
    return render_template('customer/measurements.html', m=m)


@app.route('/customer/payment')
def payment():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("""
        SELECT p.*, o.order_id, s.service_name
        FROM Payment p
        JOIN Orders o ON p.order_id = o.order_id
        JOIN Service s ON o.service_id = s.service_id
        WHERE o.customer_id = %s
        ORDER BY p.payment_date DESC
    """, (session['id'],))
    payments = cur.fetchall()
    cur.close()
    return render_template('customer/payment.html', payments=payments)


@app.route('/customer/profile', methods=['GET', 'POST'])
def profile():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    if request.method == 'POST':
        name    = request.form['name']
        phone   = request.form['phone']
        address = request.form['address']
        cur.execute("""
            UPDATE Customer SET name=%s, phone=%s, address=%s WHERE customer_id=%s
        """, (name, phone, address, session['id']))
        mysql.connection.commit()
        session['name'] = name
        flash('Profile updated!', 'success')
    cur.execute("SELECT * FROM Customer WHERE customer_id = %s", (session['id'],))
    customer = cur.fetchone()
    cur.execute("SELECT * FROM Measurement WHERE customer_id = %s", (session['id'],))
    m = cur.fetchone()
    cur.close()
    return render_template('customer/profile.html', customer=customer, m=m)

# ─────────────────────────────────────────
# BOOK SERVICE
# ─────────────────────────────────────────
@app.route('/book', methods=['GET', 'POST'])
def book():
    if session.get('role') != 'customer':
        flash('Please login to book a service.', 'warning')
        return redirect(url_for('login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("SELECT * FROM Service")
    services = cur.fetchall()
    cur.execute("SELECT * FROM Tailor")
    tailors = cur.fetchall()
    
    # Check if a specific design is selected
    design_price = None
    design_id_arg = request.args.get('design_id')
    if design_id_arg:
        cur.execute("SELECT price FROM design WHERE design_id = %s", (design_id_arg,))
        d = cur.fetchone()
        if d:
            design_price = d['price']
    if request.method == 'POST':
        service_id       = request.form['service_id']
        design_id        = request.form.get('design_id')
        tailor_id        = request.form['tailor_id']
        order_date       = request.form['order_date']
        delivery_date    = request.form['delivery_date']
        delivery_address = request.form['delivery_address']
        payment_method   = request.form['payment_method']
        transaction_id   = request.form.get('transaction_id', '')

        cur.execute("""
            INSERT INTO Orders (customer_id, tailor_id, service_id, design_id, order_date, delivery_date, status, delivery_address, payment_method, transaction_id)
            VALUES (%s, %s, %s, %s, %s, %s, 'Pending', %s, %s, %s)
        """, (session['id'], tailor_id, service_id, design_id, order_date, delivery_date, delivery_address, payment_method, transaction_id))
        mysql.connection.commit()
        cur.close()
        flash('Order placed successfully!', 'success')
        return redirect(url_for('my_orders'))
    cur.close()
    return render_template('book.html', services=services, tailors=tailors, key_id=RAZORPAY_KEY_ID, design_price=design_price)


@app.route('/book-appointment', methods=['GET', 'POST'])
def book_appointment():
    if session.get('role') != 'customer':
        flash('Please login to book an appointment.', 'warning')
        return redirect(url_for('login'))
        
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    if request.method == 'POST':
        service_id = request.form['service_id']
        date = request.form['appointment_date']
        time = request.form['appointment_time']
        message = request.form.get('message', '')
        
        cur.execute("""
            INSERT INTO Appointmentt (customer_id, service_id, appointment_date, appointment_time, message)
            VALUES (%s, %s, %s, %s, %s)
        """, (session['id'], service_id, date, time, message))
        mysql.connection.commit()
        flash('Appointment booked successfully! We will contact you soon.', 'success')
        return redirect(url_for('customer_dashboard'))
        
    from datetime import date
    today = date.today().strftime('%Y-%m-%d')
    cur.execute("SELECT * FROM Service")
    services = cur.fetchall()
    cur.close()
    return render_template('customer/book_appointment.html', services=services, today=today)


@app.route('/customer/my-appointments')
def my_appointments():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("""
        SELECT a.*, s.service_name
        FROM Appointmentt a
        JOIN Service s ON a.service_id = s.service_id
        WHERE a.customer_id = %s
        ORDER BY a.appointment_date DESC, a.appointment_time DESC
    """, (session['id'],))
    appointments = cur.fetchall()
    cur.close()
    return render_template('customer/my_appointments.html', appointments=appointments)


@app.route('/create-razorpay-order', methods=['POST'])
def create_razorpay_order():
    if session.get('role') != 'customer':
        return json.dumps({'error': 'Unauthorized'}), 401
    
    try:
        data = request.get_json()
        amount = int(float(data['amount']) * 100)  # Amount in paise
        
        order_data = {
            'amount': amount,
            'currency': 'INR',
            'payment_capture': 1
        }
        razorpay_order = razorpay_client.order.create(data=order_data)
        return json.dumps(razorpay_order)
    except Exception as e:
        return json.dumps({'error': str(e)}), 400


@app.route('/verify-payment', methods=['POST'])
def verify_payment():
    if session.get('role') != 'customer':
        return redirect(url_for('login'))
    
    payment_id = request.form.get('razorpay_payment_id')
    order_id = request.form.get('razorpay_order_id')
    signature = request.form.get('razorpay_signature')
    
    # Original order form data
    service_id = request.form.get('service_id')
    design_id = request.form.get('design_id')
    tailor_id = request.form.get('tailor_id')
    order_date = request.form.get('order_date')
    delivery_date = request.form.get('delivery_date')
    delivery_address = request.form.get('delivery_address')
    amount = request.form.get('amount')

    params_dict = {
        'razorpay_order_id': order_id,
        'razorpay_payment_id': payment_id,
        'razorpay_signature': signature
    }

    try:
        # Verify signature
        razorpay_client.utility.verify_payment_signature(params_dict)
        
        cur = mysql.connection.cursor()
        # Insert order
        cur.execute("""
            INSERT INTO Orders (customer_id, tailor_id, service_id, design_id, order_date, delivery_date, status, delivery_address, payment_method, transaction_id)
            VALUES (%s, %s, %s, %s, %s, %s, 'Pending', %s, 'Razorpay', %s)
        """, (session['id'], tailor_id, service_id, design_id, order_date, delivery_date, delivery_address, payment_id))
        
        new_order_id = cur.lastrowid
        
        # Insert payment record
        from datetime import date
        cur.execute("""
            INSERT INTO Payment (order_id, amount, payment_method, payment_date)
            VALUES (%s, %s, 'Razorpay', %s)
        """, (new_order_id, amount, date.today()))
        
        mysql.connection.commit()
        cur.close()
        
        flash('Payment successful and order placed!', 'success')
        return redirect(url_for('my_orders'))
        
    except Exception as e:
        flash(f'Payment verification failed: {str(e)}', 'danger')
        return redirect(url_for('book'))

# ─────────────────────────────────────────
# SERVICES PAGE
# ─────────────────────────────────────────
@app.route('/services')
def services():
    query = request.args.get('search', '').strip()
    category_filter = request.args.get('category', '').strip()
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    
    sql = "SELECT * FROM Service WHERE 1=1"
    params = []
    
    if query:
        sql += " AND (service_name LIKE %s OR description LIKE %s OR category LIKE %s)"
        params.extend([f"%{query}%", f"%{query}%", f"%{query}%"])
    
    if category_filter:
        sql += " AND category = %s"
        params.append(category_filter)
        
    sql += " ORDER BY category"
    cur.execute(sql, tuple(params))
    all_services = cur.fetchall()

    for service in all_services:
        if query:
            cur.execute("""
                SELECT * FROM design 
                WHERE service_id = %s AND title LIKE %s
            """, (service['service_id'], f"%{query}%"))
        else:
            cur.execute("SELECT * FROM design WHERE service_id = %s", (service['service_id'],))
        
        service['designs'] = cur.fetchall()

    # Get all unique categories for the filter bar
    cur.execute("SELECT DISTINCT category FROM Service")
    categories = [row['category'] for row in cur.fetchall()]

    # Define priority for categories
    priority = ['Shirts', 'Blouses', 'Salwars', 'Gowns', 'Embroidery', 'Alterations']
    
    # Group by category and maintain order
    categorized_services = {}
    
    # First, handle categories in our priority list
    for cat in priority:
        services_in_cat = [s for s in all_services if s['category'] == cat]
        if services_in_cat:
            categorized_services[cat] = services_in_cat
            
    # Then, handle any other categories not in the priority list
    other_cats = sorted(list(set([s['category'] for s in all_services if s['category'] not in priority])))
    for cat in other_cats:
        services_in_cat = [s for s in all_services if s['category'] == cat]
        if services_in_cat:
            categorized_services[cat] = services_in_cat

    cur.close()
    return render_template('services.html', 
                           categorized_services=categorized_services, 
                           categories=categories,
                           search_query=query, 
                           active_category=category_filter)

# ─────────────────────────────────────────
# CONTACT
# ─────────────────────────────────────────
@app.route('/contact', methods=['GET', 'POST'])
def contact():
    if request.method == 'POST':
        flash('Message sent! We will get back to you soon.', 'success')
        return redirect(url_for('contact'))
    return render_template('contact.html')

# ─────────────────────────────────────────
# ADMIN ROUTES
# ─────────────────────────────────────────
@app.route('/admin/dashboard')
def admin_dashboard():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("SELECT COUNT(*) AS total FROM Orders")
    total_orders = cur.fetchone()['total']
    cur.execute("SELECT COUNT(*) AS total FROM Customer")
    total_customers = cur.fetchone()['total']
    cur.execute("SELECT COUNT(*) AS total FROM Orders WHERE status='Pending'")
    pending = cur.fetchone()['total']
    cur.execute("SELECT COUNT(*) AS total FROM Orders WHERE status='Completed'")
    completed = cur.fetchone()['total']
    cur.execute("""
        SELECT o.*, c.name AS customer_name, s.service_name, d.title AS design_title, t.name AS tailor_name
        FROM Orders o
        JOIN Customer c ON o.customer_id = c.customer_id
        JOIN Service s ON o.service_id = s.service_id
        LEFT JOIN design d ON o.design_id = d.design_id
        JOIN Tailor t ON o.tailor_id = t.tailor_id
        ORDER BY o.order_date DESC LIMIT 10
    """)
    recent_orders = cur.fetchall()
    cur.close()
    return render_template('admin/dashboard.html',
        total_orders=total_orders, total_customers=total_customers,
        pending=pending, completed=completed, recent_orders=recent_orders)


@app.route('/admin/orders')
def admin_orders():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("""
        SELECT o.*, c.name AS customer_name, s.service_name, d.title AS design_title, t.name AS tailor_name
        FROM Orders o
        JOIN Customer c ON o.customer_id = c.customer_id
        JOIN Service s ON o.service_id = s.service_id
        LEFT JOIN design d ON o.design_id = d.design_id
        JOIN Tailor t ON o.tailor_id = t.tailor_id
        ORDER BY o.order_date DESC
    """)
    orders = cur.fetchall()
    cur.close()
    return render_template('admin/orders.html', orders=orders)


@app.route('/admin/update-order/<int:order_id>', methods=['POST'])
def update_order(order_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    status = request.form['status']
    cur = mysql.connection.cursor()
    cur.execute("UPDATE Orders SET status=%s WHERE order_id=%s", (status, order_id))
    mysql.connection.commit()
    cur.close()
    flash('Order status updated!', 'success')
    return redirect(url_for('admin_orders'))


@app.route('/admin/customers')
def admin_customers():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("SELECT * FROM Customer")
    customers = cur.fetchall()
    cur.close()
    return render_template('admin/customers.html', customers=customers)


@app.route('/admin/services')
def admin_services():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("SELECT * FROM Service")
    services = cur.fetchall()
    
    for service in services:
        cur.execute("SELECT * FROM design WHERE service_id = %s", (service['service_id'],))
        service['designs'] = cur.fetchall()
    
    cur.close()
    return render_template('admin/services.html', services=services)

@app.route('/admin/design/add', methods=['POST'])
def add_design():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    service_id = request.form['service_id']
    title = request.form['title']
    price = request.form['price']
    file = request.files['image']
    
    if file and file.filename != '':
        filename = secure_filename(file.filename)
        # Use service name for folder
        cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cur.execute("SELECT service_name FROM Service WHERE service_id = %s", (service_id,))
        service = cur.fetchone()
        
        folder_name = service['service_name'].lower().replace(' ', '_')
        upload_path = os.path.join(app.static_folder, 'images', folder_name)
        if not os.path.exists(upload_path):
            os.makedirs(upload_path)
            
        file.save(os.path.join(upload_path, filename))
        image_path = f'images/{folder_name}/{filename}'
        
        cur.execute("INSERT INTO design (title, price, image_path, service_id) VALUES (%s, %s, %s, %s)",
                    (title, price, image_path, service_id))
        mysql.connection.commit()
        cur.close()
        flash('Design added successfully!', 'success')
        
    return redirect(url_for('admin_services'))

@app.route('/admin/design/edit/<int:design_id>', methods=['POST'])
def edit_design(design_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    title = request.form['title']
    price = request.form['price']
    
    cur = mysql.connection.cursor()
    cur.execute("UPDATE design SET title=%s, price=%s WHERE design_id=%s", (title, price, design_id))
    mysql.connection.commit()
    cur.close()
    
    flash('Design updated!', 'success')
    return redirect(url_for('admin_services'))

@app.route('/admin/design/delete/<int:design_id>', methods=['POST'])
def delete_design(design_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("SELECT image_path FROM design WHERE design_id = %s", (design_id,))
    design = cur.fetchone()
    
    if design:
        # Delete file
        full_path = os.path.join(app.static_folder, design['image_path'])
        if os.path.exists(full_path):
            os.remove(full_path)
            
        cur.execute("DELETE FROM design WHERE design_id = %s", (design_id,))
        mysql.connection.commit()
        flash('Design deleted!', 'success')
    
    cur.close()
    return redirect(url_for('admin_services'))

@app.route('/admin/service/upload/<int:service_id>', methods=['POST'])
def upload_service_image(service_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    if 'image' not in request.files:
        flash('No file part', 'danger')
        return redirect(url_for('admin_services'))
    
    file = request.files['image']
    if file.filename == '':
        flash('No selected file', 'danger')
        return redirect(url_for('admin_services'))
    
    if file:
        filename = secure_filename(file.filename)
        cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
        cur.execute("SELECT service_name FROM Service WHERE service_id = %s", (service_id,))
        service = cur.fetchone()
        cur.close()
        
        if not service:
            flash('Service not found', 'danger')
            return redirect(url_for('admin_services'))
        
        folder_map = {
            'Shirt': 'shirts',
            'Blouse': 'blouses',
            'Salwar': 'salwar',
            'Alteration': 'alteration',
            'Embroidery': 'embroidery',
        }
        
        target_folder = 'others'
        for keyword, folder in folder_map.items():
            if keyword in service['service_name']:
                target_folder = folder
                break
        
        upload_path = os.path.join(app.static_folder, 'images', target_folder)
        if not os.path.exists(upload_path):
            os.makedirs(upload_path)
            
        file.save(os.path.join(upload_path, filename))
        flash(f'Image {filename} uploaded successfully to {target_folder}!', 'success')
        
    return redirect(url_for('admin_services'))

@app.route('/admin/service/add', methods=['POST'])
def add_service():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    name = request.form['service_name']
    price = request.form['price']
    description = request.form['description']
    
    cur = mysql.connection.cursor()
    cur.execute("INSERT INTO Service (service_name, price, description) VALUES (%s, %s, %s)", 
                (name, price, description))
    mysql.connection.commit()
    cur.close()
    
    # Create the folder for images if it doesn't exist
    folder_name = name.lower().replace(' ', '_')
    path = os.path.join(app.static_folder, 'images', folder_name)
    if not os.path.exists(path):
        os.makedirs(path)
        
    flash('New service added successfully!', 'success')
    return redirect(url_for('admin_services'))

@app.route('/admin/service/edit/<int:service_id>', methods=['POST'])
def edit_service(service_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    name = request.form['service_name']
    price = request.form['price']
    description = request.form['description']
    
    cur = mysql.connection.cursor()
    cur.execute("UPDATE Service SET service_name=%s, price=%s, description=%s WHERE service_id=%s",
                (name, price, description, service_id))
    mysql.connection.commit()
    cur.close()
    
    flash('Service details updated!', 'success')
    return redirect(url_for('admin_services'))

@app.route('/admin/service/delete/<int:service_id>', methods=['POST'])
def delete_service(service_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    cur = mysql.connection.cursor()
    try:
        cur.execute("DELETE FROM Service WHERE service_id = %s", (service_id,))
        mysql.connection.commit()
        flash('Service deleted successfully!', 'success')
    except Exception as e:
        flash('Cannot delete service (it may have active orders).', 'danger')
    cur.close()
    
    return redirect(url_for('admin_services'))

@app.route('/admin/service/delete-image', methods=['POST'])
def delete_service_image():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    
    image_path = request.form.get('image_path')
    if not image_path:
        flash('No image path provided', 'danger')
        return redirect(url_for('admin_services'))
    
    # Security check: ensure the path is within the static/images directory
    full_path = os.path.abspath(os.path.join(app.static_folder, image_path))
    static_images_dir = os.path.abspath(os.path.join(app.static_folder, 'images'))
    
    if not full_path.startswith(static_images_dir):
        flash('Invalid image path', 'danger')
        return redirect(url_for('admin_services'))
    
    if os.path.exists(full_path):
        os.remove(full_path)
        flash('Image deleted successfully!', 'success')
    else:
        flash('Image not found on server', 'danger')
        
    return redirect(url_for('admin_services'))


@app.route('/admin/tailors')
def admin_tailors():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("SELECT * FROM Tailor")
    tailors = cur.fetchall()
    cur.close()
    return render_template('admin/tailors.html', tailors=tailors)


@app.route('/admin/payments')
def admin_payments():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("""
        SELECT p.*, c.name AS customer_name, s.service_name
        FROM Payment p
        JOIN Orders o ON p.order_id = o.order_id
        JOIN Customer c ON o.customer_id = c.customer_id
        JOIN Service s ON o.service_id = s.service_id
        ORDER BY p.payment_date DESC
    """)
    payments = cur.fetchall()
    cur.close()
    return render_template('admin/payments.html', payments=payments)


@app.route('/admin/appointments')
def admin_appointments():
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    cur = mysql.connection.cursor(MySQLdb.cursors.DictCursor)
    cur.execute("""
        SELECT a.*, c.name AS customer_name, s.service_name
        FROM Appointmentt a
        JOIN Customer c ON a.customer_id = c.customer_id
        JOIN Service s ON a.service_id = s.service_id
        ORDER BY a.appointment_date DESC
    """)
    appointments = cur.fetchall()
    cur.close()
    return render_template('admin/appointments.html', appointments=appointments)


@app.route('/admin/update-appointment/<int:appointment_id>', methods=['POST'])
def update_appointment(appointment_id):
    if session.get('role') != 'admin':
        return redirect(url_for('admin_login'))
    status = request.form['status']
    cur = mysql.connection.cursor()
    cur.execute("UPDATE Appointmentt SET status=%s WHERE appointment_id=%s", (status, appointment_id))
    mysql.connection.commit()
    cur.close()
    flash('Appointment status updated!', 'success')
    return redirect(url_for('admin_appointments'))


if __name__ == '__main__':
    app.run(debug=True)













