import os
import random
import re
import secrets
import sqlite3
from datetime import datetime, timedelta
from functools import wraps
from math import ceil
from urllib.parse import urlencode

from flask import (Flask, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db.sqlite")
PER_PAGE = 8
STATUSES = ["Pending", "Preparing", "Out for Delivery", "Delivered", "Cancelled"]

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_SAMESITE="Lax",
)
app.json.sort_keys = False

ORDER_SQL = """
SELECT o.id, o.customer_id, o.status, o.created_at, c.name AS customer, c.phone,
  (SELECT COALESCE(SUM(quantity * price), 0) FROM order_items WHERE order_id = o.id) AS total,
  (SELECT GROUP_CONCAT(f.name || ' x' || i.quantity, ', ')
     FROM order_items i JOIN foods f ON f.id = i.food_id WHERE i.order_id = o.id) AS items
FROM orders o JOIN customers c ON c.id = o.customer_id
"""


# ---------------- Database ----------------
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


@app.teardown_appcontext
def close_db(_error=None):
    db = g.pop("db", None)
    if db:
        db.close()


def query(sql, params=(), one=False):
    rows = [dict(r) for r in get_db().execute(sql, params).fetchall()]
    return (rows[0] if rows else None) if one else rows


def init_db():
    db = get_db()
    db.executescript("""
    CREATE TABLE IF NOT EXISTS users(
        id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS categories(
        id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT);
    CREATE TABLE IF NOT EXISTS foods(
        id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
        category_id INTEGER NOT NULL REFERENCES categories(id),
        price REAL NOT NULL CHECK(price > 0),
        available INTEGER NOT NULL DEFAULT 1, description TEXT);
    CREATE TABLE IF NOT EXISTS customers(
        id INTEGER PRIMARY KEY, name TEXT NOT NULL, email TEXT,
        phone TEXT UNIQUE NOT NULL, address TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS orders(
        id INTEGER PRIMARY KEY,
        customer_id INTEGER NOT NULL REFERENCES customers(id),
        status TEXT NOT NULL, created_at TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS order_items(
        id INTEGER PRIMARY KEY,
        order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,
        food_id INTEGER NOT NULL REFERENCES foods(id),
        quantity INTEGER NOT NULL CHECK(quantity > 0), price REAL NOT NULL);
    """)
    if not db.execute("SELECT 1 FROM users").fetchone():
        seed_data(db)


def seed_data(db):
    with db:
        db.executemany("INSERT INTO users(username,password,role) VALUES(?,?,?)", [
            ("admin", generate_password_hash("admin123"), "admin"),
            ("user", generate_password_hash("user123"), "user")])
        db.executemany("INSERT INTO categories(name,description) VALUES(?,?)", [
            ("Starters", "Snacks and appetisers"), ("Main Course", "Curries and rice"),
            ("Fast Food", "Pizza, burgers and more"), ("Desserts", "Sweet treats"),
            ("Beverages", "Hot and cold drinks")])
        foods = [
            ("Paneer Tikka", 1, 220), ("Veg Spring Rolls", 1, 160), ("Chicken 65", 1, 240),
            ("Veg Biryani", 2, 190), ("Chicken Biryani", 2, 260), ("Butter Paneer Masala", 2, 230),
            ("Margherita Pizza", 3, 249), ("Veg Burger", 3, 120), ("French Fries", 3, 99),
            ("Gulab Jamun", 4, 80), ("Chocolate Brownie", 4, 130),
            ("Masala Chai", 5, 30), ("Cold Coffee", 5, 110), ("Fresh Lime Soda", 5, 60)]
        db.executemany(
            "INSERT INTO foods(name,category_id,price,description) VALUES(?,?,?,?)",
            [(n, c, p, f"Freshly prepared {n.lower()}") for n, c, p in foods])
        names = ["Aarav Sharma", "Priya Patil", "Rahul Desai", "Sneha Kulkarni",
                 "Imran Shaikh", "Anita Joshi", "Vikram Rao", "Maria Dsouza",
                 "Karan Mehta", "Neha Iyer"]
        db.executemany(
            "INSERT INTO customers(name,email,phone,address) VALUES(?,?,?,?)",
            [(n, n.split()[0].lower() + "@example.com", f"90000000{i:02d}",
              f"{10 + i}, Sample Street") for i, n in enumerate(names, 1)])
        rng = random.Random(7)
        for i in range(30):
            days = i % 7
            when = datetime.now() - timedelta(days=days, minutes=rng.randint(0, 300))
            status = rng.choice(STATUSES[:4] if days == 0 else ["Delivered"] * 5 + ["Cancelled"])
            order_id = db.execute(
                "INSERT INTO orders(customer_id,status,created_at) VALUES(?,?,?)",
                (rng.randint(1, len(names)), status, when.strftime("%Y-%m-%d %H:%M"))).lastrowid
            for food_id in rng.sample(range(1, len(foods) + 1), rng.randint(1, 3)):
                db.execute(
                    "INSERT INTO order_items(order_id,food_id,quantity,price) VALUES(?,?,?,?)",
                    (order_id, food_id, rng.randint(1, 3), foods[food_id - 1][2]))


# ---------------- Security and helpers ----------------
def login_required(view):
    @wraps(view)
    def wrapper(*args, **kwargs):
        if "user" not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for("login"))
        return view(*args, **kwargs)
    return wrapper


def admin_required(view):
    @wraps(view)
    @login_required
    def wrapper(*args, **kwargs):
        if session["role"] != "admin":
            abort(403)
        return view(*args, **kwargs)
    return wrapper


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST" and request.form.get("csrf") != session["csrf"]:
        abort(400, "Session expired. Refresh the page and try again.")


def page_url(number):
    args = request.args.to_dict()
    args["page"] = number
    return "?" + urlencode(args)


app.add_template_global(page_url)


@app.context_processor
def inject_globals():
    return {"is_admin": session.get("role") == "admin", "STATUSES": STATUSES}


def paginate(sql, where, params, order):
    if where:
        sql += " WHERE " + " AND ".join(where)
    total = query(f"SELECT COUNT(*) AS n FROM ({sql})", params, one=True)["n"]
    pages = max(ceil(total / PER_PAGE), 1)
    page = min(max(request.args.get("page", 1, type=int), 1), pages)
    rows = query(f"{sql} ORDER BY {order} LIMIT ? OFFSET ?",
                 [*params, PER_PAGE, (page - 1) * PER_PAGE])
    return {"rows": rows, "total": total, "page": page, "pages": pages}


def get_or_404(table, record_id):
    return query(f"SELECT * FROM {table} WHERE id=?", (record_id,), one=True) or abort(404)


def save(table, data, record_id=None):
    """Insert or update. Table and column names come from code only."""
    db = get_db()
    try:
        with db:
            if record_id:
                cols = ", ".join(f"{k}=?" for k in data)
                db.execute(f"UPDATE {table} SET {cols} WHERE id=?", [*data.values(), record_id])
            else:
                marks = ", ".join("?" * len(data))
                db.execute(f"INSERT INTO {table}({', '.join(data)}) VALUES({marks})",
                           list(data.values()))
    except sqlite3.IntegrityError:
        flash("That name or phone number already exists, or a value is invalid.", "danger")
        return False
    flash("Record saved successfully.", "success")
    return True


def remove(table, record_id, endpoint):
    get_or_404(table, record_id)
    db = get_db()
    try:
        with db:
            db.execute(f"DELETE FROM {table} WHERE id=?", (record_id,))
        flash("Record deleted.", "success")
    except sqlite3.IntegrityError:
        flash("Cannot delete: other records depend on this one.", "danger")
    return redirect(url_for(endpoint))


def field(name):
    return request.form.get(name, "").strip()


# ---------------- Authentication and pages ----------------
@app.route("/")
def index():
    return redirect(url_for("home")) if "user" in session else render_template("index.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = query("SELECT * FROM users WHERE username=?", (field("username"),), one=True)
        if user and check_password_hash(user["password"], request.form.get("password", "")):
            session.clear()
            session.update(user=user["username"], role=user["role"])
            flash(f"Welcome, {user['username']}!", "success")
            return redirect(url_for("home"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))


@app.route("/home")
@login_required
def home():
    recent = query(ORDER_SQL + " ORDER BY o.created_at DESC LIMIT 5")
    pending = query("SELECT COUNT(*) AS n FROM orders WHERE status IN ('Pending','Preparing')",
                    one=True)["n"]
    return render_template("home.html", recent=recent, pending=pending)


@app.route("/dashboard")
@login_required
def dashboard():
    stats = query("""SELECT
        (SELECT COUNT(*) FROM foods) AS foods,
        (SELECT COUNT(*) FROM categories) AS categories,
        (SELECT COUNT(*) FROM customers) AS customers,
        (SELECT COUNT(*) FROM orders) AS orders,
        (SELECT COALESCE(SUM(i.quantity * i.price), 0) FROM order_items i
           JOIN orders o ON o.id = i.order_id WHERE o.status != 'Cancelled') AS revenue""", one=True)
    valid = query("SELECT COUNT(*) AS n FROM orders WHERE status != 'Cancelled'", one=True)["n"]
    stats["average"] = stats["revenue"] / valid if valid else 0

    days = [(datetime.now() - timedelta(days=d)).strftime("%Y-%m-%d") for d in range(6, -1, -1)]
    daily = {r["day"]: r["value"] for r in query("""
        SELECT substr(o.created_at, 1, 10) AS day, SUM(i.quantity * i.price) AS value
        FROM orders o JOIN order_items i ON i.order_id = o.id
        WHERE o.status != 'Cancelled' GROUP BY day""")}

    def series(sql):
        rows = query(sql)
        return {"labels": [r["label"] for r in rows], "values": [r["value"] for r in rows]}

    charts = {
        "revenue": {"labels": [d[5:] for d in days], "values": [daily.get(d, 0) for d in days]},
        "status": series("SELECT status AS label, COUNT(*) AS value FROM orders GROUP BY status"),
        "top": series("""SELECT f.name AS label, SUM(i.quantity) AS value FROM order_items i
                         JOIN foods f ON f.id = i.food_id JOIN orders o ON o.id = i.order_id
                         WHERE o.status != 'Cancelled'
                         GROUP BY f.id ORDER BY value DESC LIMIT 5"""),
        "category": series("""SELECT c.name AS label, COUNT(f.id) AS value FROM categories c
                              LEFT JOIN foods f ON f.category_id = c.id GROUP BY c.id"""),
    }
    return render_template("dashboard.html", stats=stats, charts=charts)


# ---------------- Categories ----------------
@app.route("/categories")
@login_required
def categories():
    where, params = [], []
    q = request.args.get("q", "").strip()
    usage = request.args.get("usage", "")
    if q:
        where.append("(name LIKE ? OR description LIKE ?)")
        params += [f"%{q}%"] * 2
    if usage in ("used", "empty"):
        where.append("item_count > 0" if usage == "used" else "item_count = 0")
    sql = """SELECT * FROM (SELECT c.*, (SELECT COUNT(*) FROM foods
             WHERE category_id = c.id) AS item_count FROM categories c)"""
    return render_template("category_view.html", **paginate(sql, where, params, "name"))


@app.route("/categories/add", methods=["GET", "POST"])
@app.route("/categories/<int:record_id>/edit", methods=["GET", "POST"])
@admin_required
def category_form(record_id=None):
    record = get_or_404("categories", record_id) if record_id else {}
    if request.method == "POST":
        record = request.form
        data = {"name": field("name"), "description": field("description")}
        if not data["name"]:
            flash("Name is required.", "danger")
        elif save("categories", data, record_id):
            return redirect(url_for("categories"))
    return render_template("category_add.html", record=record, record_id=record_id)


@app.route("/categories/<int:record_id>/delete", methods=["POST"])
@admin_required
def category_delete(record_id):
    return remove("categories", record_id, "categories")


# ---------------- Food items ----------------
@app.route("/foods")
@login_required
def foods():
    where, params = [], []
    q = request.args.get("q", "").strip()
    category = request.args.get("category", type=int)
    available = request.args.get("available", "")
    if q:
        where.append("(f.name LIKE ? OR f.description LIKE ?)")
        params += [f"%{q}%"] * 2
    if category:
        where.append("f.category_id = ?")
        params.append(category)
    if available in ("0", "1"):
        where.append("f.available = ?")
        params.append(int(available))
    sql = "SELECT f.*, c.name AS category FROM foods f JOIN categories c ON c.id = f.category_id"
    return render_template("food_view.html",
                           categories=query("SELECT * FROM categories ORDER BY name"),
                           **paginate(sql, where, params, "f.name"))


@app.route("/foods/add", methods=["GET", "POST"])
@app.route("/foods/<int:record_id>/edit", methods=["GET", "POST"])
@admin_required
def food_form(record_id=None):
    record = get_or_404("foods", record_id) if record_id else {"available": 1}
    if request.method == "POST":
        record = request.form
        price = request.form.get("price", 0, type=float)
        category = request.form.get("category_id", type=int)
        data = {"name": field("name"), "category_id": category, "price": price,
                "available": 1 if request.form.get("available") else 0,
                "description": field("description")}
        if not data["name"] or not category or not 0 < price <= 100000:
            flash("Enter a name, a category and a valid price.", "danger")
        elif save("foods", data, record_id):
            return redirect(url_for("foods"))
    return render_template("food_add.html", record=record, record_id=record_id,
                           categories=query("SELECT * FROM categories ORDER BY name"))


@app.route("/foods/<int:record_id>/delete", methods=["POST"])
@admin_required
def food_delete(record_id):
    return remove("foods", record_id, "foods")


# ---------------- Customers ----------------
@app.route("/customers")
@login_required
def customers():
    where, params = [], []
    q = request.args.get("q", "").strip()
    activity = request.args.get("activity", "")
    if q:
        where.append("(name LIKE ? OR phone LIKE ? OR email LIKE ? OR address LIKE ?)")
        params += [f"%{q}%"] * 4
    if activity in ("ordered", "new"):
        where.append("order_count > 0" if activity == "ordered" else "order_count = 0")
    sql = """SELECT * FROM (SELECT c.*, (SELECT COUNT(*) FROM orders
             WHERE customer_id = c.id) AS order_count FROM customers c)"""
    return render_template("customer_view.html", **paginate(sql, where, params, "name"))


@app.route("/customers/add", methods=["GET", "POST"])
@app.route("/customers/<int:record_id>/edit", methods=["GET", "POST"])
@login_required
def customer_form(record_id=None):
    record = get_or_404("customers", record_id) if record_id else {}
    if request.method == "POST":
        record = request.form
        data = {k: field(k) for k in ("name", "email", "phone", "address")}
        if not data["name"] or not data["address"]:
            flash("Name and address are required.", "danger")
        elif not re.fullmatch(r"\+?\d{10,13}", data["phone"]):
            flash("Phone must contain 10 to 13 digits.", "danger")
        elif save("customers", data, record_id):
            return redirect(url_for("customers"))
    return render_template("customer_add.html", record=record, record_id=record_id)


@app.route("/customers/<int:record_id>/delete", methods=["POST"])
@login_required
def customer_delete(record_id):
    return remove("customers", record_id, "customers")


# ---------------- Orders ----------------
@app.route("/orders")
@login_required
def orders():
    where, params = [], []
    q = request.args.get("q", "").strip()
    status = request.args.get("status", "")
    date_from = request.args.get("from", "")
    date_to = request.args.get("to", "")
    if q:
        where.append("(customer LIKE ? OR phone LIKE ? OR items LIKE ? OR CAST(id AS TEXT) = ?)")
        params += [f"%{q}%"] * 3 + [q.lstrip("#")]
    if status in STATUSES:
        where.append("status = ?")
        params.append(status)
    if date_from:
        where.append("date(created_at) >= ?")
        params.append(date_from)
    if date_to:
        where.append("date(created_at) <= ?")
        params.append(date_to)
    return render_template("order_view.html", **paginate(
        f"SELECT * FROM ({ORDER_SQL})", where, params, "created_at DESC, id DESC"))


@app.route("/orders/add", methods=["GET", "POST"])
@app.route("/orders/<int:record_id>/edit", methods=["GET", "POST"])
@login_required
def order_form(record_id=None):
    order = get_or_404("orders", record_id) if record_id else {"status": "Pending"}
    saved = query("SELECT food_id, quantity, price FROM order_items WHERE order_id=?",
                  (record_id,)) if record_id else []
    old_prices = {i["food_id"]: i["price"] for i in saved}
    menu = {f["id"]: f for f in query("SELECT * FROM foods ORDER BY name")}
    choices = [{"id": f["id"], "name": f["name"], "price": old_prices.get(f["id"], f["price"])}
               for f in menu.values() if f["available"] or f["id"] in old_prices]
    lines = saved

    if request.method == "POST":
        order = request.form
        customer_id = request.form.get("customer_id", type=int)
        status = field("status")
        lines, wanted, valid = [], {}, True
        allowed = {c["id"] for c in choices}
        for raw_id, raw_qty in zip(request.form.getlist("food_id"),
                                   request.form.getlist("quantity")):
            try:
                food_id, qty = int(raw_id), int(raw_qty)
            except ValueError:
                valid = False
                continue
            lines.append({"food_id": food_id, "quantity": qty})
            if food_id not in allowed or not 1 <= qty <= 50:
                valid = False
            wanted[food_id] = wanted.get(food_id, 0) + qty

        customer = query("SELECT id FROM customers WHERE id=?", (customer_id,), one=True)
        if not valid or not wanted or not customer or status not in STATUSES:
            flash("Choose a customer, a status and at least one valid item (quantity 1-50).",
                  "danger")
        else:
            db = get_db()
            with db:  # order and items are saved together
                if record_id:
                    order_id = record_id
                    db.execute("UPDATE orders SET customer_id=?, status=? WHERE id=?",
                               (customer_id, status, order_id))
                    db.execute("DELETE FROM order_items WHERE order_id=?", (order_id,))
                else:
                    order_id = db.execute(
                        "INSERT INTO orders(customer_id,status,created_at) VALUES(?,?,?)",
                        (customer_id, status,
                         datetime.now().strftime("%Y-%m-%d %H:%M"))).lastrowid
                db.executemany(
                    "INSERT INTO order_items(order_id,food_id,quantity,price) VALUES(?,?,?,?)",
                    [(order_id, f, n, old_prices.get(f, menu[f]["price"]))
                     for f, n in wanted.items()])
            flash(f"Order #{order_id} saved.", "success")
            return redirect(url_for("orders"))

    return render_template("order_add.html", order=order, record_id=record_id,
                           lines=lines, choices=choices,
                           customers=query("SELECT * FROM customers ORDER BY name"))


@app.route("/orders/<int:record_id>/delete", methods=["POST"])
@login_required
def order_delete(record_id):
    return remove("orders", record_id, "orders")


@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
def handle_error(error):
    flash(error.description, "danger")
    return render_template("index.html"), error.code


with app.app_context():
    init_db()

if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")