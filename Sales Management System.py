"""
Sales Intelligence Hub  -  Branch-Based Sales Management System
================================================================
SINGLE-FILE VERSION  (Python + MySQL + Streamlit)

  python app.py setup            -> create schema, triggers, demo data, demo users
  python app.py setup --reset    -> drop the database first, then rebuild
  streamlit run app.py           -> start the dashboard

Sections
  1. Imports & configuration          5. Services (data access + RBAC)
  2. Database connection (MySQL)      6. UI pages (Streamlit)
  3. Authentication                   7. App routing (login / navigation)
  4. 20 predefined SQL queries        8. Database set-up script
"""
import hashlib
import hmac
import os
import re
import sys
from contextlib import contextmanager
from datetime import date
from decimal import Decimal
from pathlib import Path

import mysql.connector
import pandas as pd
import plotly.express as px
import streamlit as st
from dotenv import load_dotenv
from mysql.connector import Error as MySQLError, IntegrityError

# =====================================================================
# 1. CONFIGURATION  (values come from environment variables / .env)
# =====================================================================
load_dotenv()

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "localhost"),
    "port": int(os.getenv("DB_PORT", "3306")),
    "user": os.getenv("DB_USER", "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME", "sales_management_system"),
}
PRODUCTS = ["DS", "DA", "BA", "FSD"]
PAYMENT_METHODS = ["Cash", "UPI", "Card"]
SQL_DIR = Path(__file__).parent / "sql"


# =====================================================================
# 2. DATABASE CONNECTION  (Python <-> MySQL)
# =====================================================================
def get_connection(with_database: bool = True):
    cfg = dict(DB_CONFIG)
    if not with_database:
        cfg.pop("database", None)
    return mysql.connector.connect(**cfg)


@contextmanager
def connection():
    conn = get_connection()
    try:
        yield conn
    finally:
        conn.close()


def _clean(rows):
    """Convert Decimal -> float so pandas / charts behave."""
    return [{k: (float(v) if isinstance(v, Decimal) else v) for k, v in r.items()} for r in rows]


def fetch_df(sql: str, params=None) -> pd.DataFrame:
    """Run a SELECT and return a DataFrame."""
    with connection() as conn:
        cur = conn.cursor(dictionary=True)
        cur.execute(sql, params or {})
        rows = cur.fetchall()
        cols = [d[0] for d in cur.description]
        cur.close()
    return pd.DataFrame(_clean(rows), columns=cols)


def execute(sql: str, params=None) -> int:
    """Run an INSERT/UPDATE, commit, return last inserted id."""
    with connection() as conn:
        cur = conn.cursor()
        cur.execute(sql, params or {})
        conn.commit()
        last_id = cur.lastrowid
        cur.close()
    return last_id


# =====================================================================
# 3. AUTHENTICATION
# =====================================================================
ITERATIONS = 120_000


def hash_password(password: str) -> str:
    """Return 'salt$hash' (PBKDF2-HMAC-SHA256)."""
    salt = os.urandom(16).hex()
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), ITERATIONS).hex()
    return f"{salt}${digest}"


def verify_password(password: str, stored: str) -> bool:
    try:
        salt, digest = stored.split("$", 1)
    except ValueError:
        return False
    test = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), ITERATIONS).hex()
    return hmac.compare_digest(test, digest)


def authenticate(username: str, password: str):
    """Validate credentials against the users table. Returns a user dict or None."""
    df = fetch_df(
        """SELECT u.user_id, u.username, u.password, u.role, u.email, u.branch_id, b.branch_name
           FROM users u LEFT JOIN branches b ON b.branch_id = u.branch_id
           WHERE u.username = %(u)s""",
        {"u": username.strip()},
    )
    if df.empty:
        return None
    row = df.iloc[0]
    if not verify_password(password, row["password"]):
        return None
    branch_id = None if row["branch_id"] is None or row["branch_id"] != row["branch_id"] else int(row["branch_id"])
    return {
        "user_id": int(row["user_id"]),
        "username": row["username"],
        "role": row["role"],
        "email": row["email"],
        "branch_id": branch_id,
        "branch_name": row["branch_name"] if branch_id else "All Branches",
    }


# =====================================================================
# 4. PREDEFINED SQL QUERIES (20)  -  role-scoped
#    {WHERE_SCOPE}/{AND_SCOPE} lines are removed for Super Admin and
#    replaced by a branch filter for Admin.
# =====================================================================
CS_SCOPE = "cs.branch_id = %(bid)s"

QUERIES = [
    # ------------------------------------------------------------------ BASIC
    dict(no=1, category="Basic", title="All records from customer_sales", scope=CS_SCOPE,
         sql="""SELECT *
FROM customer_sales cs
{WHERE_SCOPE}
ORDER BY cs.sale_id;"""),
    dict(no=2, category="Basic", title="All records from branches", scope="b.branch_id = %(bid)s",
         sql="""SELECT *
FROM branches b
{WHERE_SCOPE}
ORDER BY b.branch_id;"""),
    dict(no=3, category="Basic", title="All records from payment_splits",
         scope="ps.sale_id IN (SELECT sale_id FROM customer_sales WHERE branch_id = %(bid)s)",
         sql="""SELECT *
FROM payment_splits ps
{WHERE_SCOPE}
ORDER BY ps.payment_id;"""),
    dict(no=4, category="Basic", title="Sales with status = 'Open'", scope=CS_SCOPE,
         sql="""SELECT *
FROM customer_sales cs
WHERE cs.status = 'Open'
{AND_SCOPE}
ORDER BY cs.`date`;"""),
    dict(no=5, category="Basic", title="All sales of the Chennai branch", scope=CS_SCOPE,
         sql="""SELECT cs.*
FROM customer_sales cs
JOIN branches b ON b.branch_id = cs.branch_id
WHERE b.branch_name = 'Chennai'
{AND_SCOPE}
ORDER BY cs.`date`;"""),
    # ------------------------------------------------------------ AGGREGATION
    dict(no=6, category="Aggregation", title="Total gross sales (all branches)", scope=CS_SCOPE,
         sql="""SELECT SUM(cs.gross_sales) AS total_gross_sales
FROM customer_sales cs
{WHERE_SCOPE};"""),
    dict(no=7, category="Aggregation", title="Total received amount", scope=CS_SCOPE,
         sql="""SELECT SUM(cs.received_amount) AS total_received_amount
FROM customer_sales cs
{WHERE_SCOPE};"""),
    dict(no=8, category="Aggregation", title="Total pending amount", scope=CS_SCOPE,
         sql="""SELECT SUM(cs.pending_amount) AS total_pending_amount
FROM customer_sales cs
{WHERE_SCOPE};"""),
    dict(no=9, category="Aggregation", title="Number of sales per branch", scope="b.branch_id = %(bid)s",
         sql="""SELECT b.branch_name, COUNT(cs.sale_id) AS total_sales
FROM branches b
LEFT JOIN customer_sales cs ON cs.branch_id = b.branch_id
{WHERE_SCOPE}
GROUP BY b.branch_id, b.branch_name
ORDER BY total_sales DESC;"""),
    dict(no=10, category="Aggregation", title="Average gross sales amount", scope=CS_SCOPE,
         sql="""SELECT ROUND(AVG(cs.gross_sales), 2) AS average_gross_sales
FROM customer_sales cs
{WHERE_SCOPE};"""),
    # ------------------------------------------------------------------- JOIN
    dict(no=11, category="Join", title="Sales details with branch name", scope=CS_SCOPE,
         sql="""SELECT cs.sale_id, cs.`date`, cs.name, cs.product_name, cs.gross_sales,
       cs.received_amount, cs.pending_amount, cs.status, b.branch_name
FROM customer_sales cs
JOIN branches b ON b.branch_id = cs.branch_id
{WHERE_SCOPE}
ORDER BY cs.sale_id;"""),
    dict(no=12, category="Join", title="Sales with total payment received (payment_splits)", scope=CS_SCOPE,
         sql="""SELECT cs.sale_id, cs.name, cs.gross_sales,
       COUNT(ps.payment_id)               AS payment_count,
       COALESCE(SUM(ps.amount_paid), 0)   AS total_paid,
       cs.pending_amount
FROM customer_sales cs
LEFT JOIN payment_splits ps ON ps.sale_id = cs.sale_id
{WHERE_SCOPE}
GROUP BY cs.sale_id, cs.name, cs.gross_sales, cs.pending_amount
ORDER BY cs.sale_id;"""),
    dict(no=13, category="Join", title="Branch-wise total gross sales", scope="b.branch_id = %(bid)s",
         sql="""SELECT b.branch_name, SUM(cs.gross_sales) AS total_gross_sales
FROM branches b
JOIN customer_sales cs ON cs.branch_id = b.branch_id
{WHERE_SCOPE}
GROUP BY b.branch_id, b.branch_name
ORDER BY total_gross_sales DESC;"""),
    dict(no=14, category="Join", title="Sales along with payment method used", scope=CS_SCOPE,
         sql="""SELECT cs.sale_id, cs.name, cs.product_name,
       ps.payment_date, ps.amount_paid, ps.payment_method
FROM customer_sales cs
JOIN payment_splits ps ON ps.sale_id = cs.sale_id
{WHERE_SCOPE}
ORDER BY cs.sale_id, ps.payment_date;"""),
    dict(no=15, category="Join", title="Sales along with branch admin name", scope=CS_SCOPE,
         sql="""SELECT cs.sale_id, cs.name AS customer, cs.gross_sales,
       b.branch_name, b.branch_admin_name
FROM customer_sales cs
JOIN branches b ON b.branch_id = cs.branch_id
{WHERE_SCOPE}
ORDER BY cs.sale_id;"""),
    # -------------------------------------------------------------- FINANCIAL
    dict(no=16, category="Financial", title="Sales with pending amount > 5000", scope=CS_SCOPE,
         sql="""SELECT cs.sale_id, cs.name, cs.mobile_number, cs.gross_sales,
       cs.received_amount, cs.pending_amount
FROM customer_sales cs
WHERE cs.pending_amount > 5000
{AND_SCOPE}
ORDER BY cs.pending_amount DESC;"""),
    dict(no=17, category="Financial", title="Top 3 highest gross sales", scope=CS_SCOPE,
         sql="""SELECT cs.sale_id, cs.name, cs.product_name, cs.gross_sales
FROM customer_sales cs
{WHERE_SCOPE}
ORDER BY cs.gross_sales DESC
LIMIT 3;"""),
    dict(no=18, category="Financial", title="Branch with highest total gross sales", scope="b.branch_id = %(bid)s",
         sql="""SELECT b.branch_name, SUM(cs.gross_sales) AS total_gross_sales
FROM branches b
JOIN customer_sales cs ON cs.branch_id = b.branch_id
{WHERE_SCOPE}
GROUP BY b.branch_id, b.branch_name
ORDER BY total_gross_sales DESC
LIMIT 1;"""),
    dict(no=19, category="Financial", title="Monthly sales summary (year & month)", scope=CS_SCOPE,
         sql="""SELECT YEAR(cs.`date`)  AS sales_year,
       MONTH(cs.`date`) AS sales_month,
       COUNT(*)                AS total_sales,
       SUM(cs.gross_sales)     AS gross_sales,
       SUM(cs.received_amount) AS received_amount,
       SUM(cs.pending_amount)  AS pending_amount
FROM customer_sales cs
{WHERE_SCOPE}
GROUP BY YEAR(cs.`date`), MONTH(cs.`date`)
ORDER BY sales_year, sales_month;"""),
    dict(no=20, category="Financial", title="Payment method-wise total collection",
         scope="ps.sale_id IN (SELECT sale_id FROM customer_sales WHERE branch_id = %(bid)s)",
         sql="""SELECT ps.payment_method,
       COUNT(*)            AS payments,
       SUM(ps.amount_paid) AS total_collection
FROM payment_splits ps
{WHERE_SCOPE}
GROUP BY ps.payment_method
ORDER BY total_collection DESC;"""),
]


def render_query(query: dict, branch_id=None):
    """Return (sql, params) for the given role scope. branch_id=None => Super Admin."""
    sql = query["sql"]
    if branch_id is None:
        sql = re.sub(r"\n\{(WHERE|AND)_SCOPE\}", "", sql)
        return sql, {}
    sql = sql.replace("{WHERE_SCOPE}", "WHERE " + query["scope"])
    sql = sql.replace("{AND_SCOPE}", "AND " + query["scope"])
    return sql, {"bid": branch_id}


def build_queries_sql(path="sql/04_analytical_queries.sql"):
    """Export all 20 queries (Super Admin / unscoped form) to a .sql file."""
    lines = ["-- File 4 of 4 : 20 analytical queries (Basic / Aggregation / Join / Financial)",
             "USE sales_management_system;", ""]
    cat = None
    for q in QUERIES:
        if q["category"] != cat:
            cat = q["category"]
            lines += ["", "-- " + "=" * 66, f"--  {cat.upper()} QUERIES", "-- " + "=" * 66]
        sql, _ = render_query(q)
        lines += ["", f"-- Q{q['no']}. {q['title']}", sql]
    Path(path).write_text("\n".join(lines) + "\n", encoding="utf-8")




# =====================================================================
# 5. SERVICES  (data access + business rules; RBAC enforced server-side)
# =====================================================================
# ----------------------------------------------------------------- scope helper
def effective_branch(user, requested_branch_id=None):
    """Admin -> always their own branch. Super Admin -> requested branch or None (all)."""
    if user["role"] == "Admin":
        return user["branch_id"]
    return requested_branch_id


def _where(conds):
    return ("WHERE " + " AND ".join(conds)) if conds else ""


# ------------------------------------------------------------------- reference
def list_branches(user):
    sql = "SELECT branch_id, branch_name, branch_admin_name FROM branches"
    params = {}
    if user["role"] == "Admin":
        sql += " WHERE branch_id = %(b)s"
        params["b"] = user["branch_id"]
    return fetch_df(sql + " ORDER BY branch_name", params)


# ----------------------------------------------------------------------- sales
def get_sales(user, branch_id=None, status=None, date_from=None, date_to=None,
              product=None, search=None):
    branch_id = effective_branch(user, branch_id)
    conds, p = [], {}
    if branch_id:
        conds.append("cs.branch_id = %(b)s"); p["b"] = branch_id
    if status and status != "All":
        conds.append("cs.status = %(s)s"); p["s"] = status
    if product and product != "All":
        conds.append("cs.product_name = %(pr)s"); p["pr"] = product
    if date_from:
        conds.append("cs.`date` >= %(df)s"); p["df"] = date_from
    if date_to:
        conds.append("cs.`date` <= %(dt)s"); p["dt"] = date_to
    if search:
        conds.append("(cs.name LIKE %(q)s OR cs.mobile_number LIKE %(q)s)"); p["q"] = f"%{search}%"
    return fetch_df(
        f"""SELECT cs.sale_id, b.branch_name, cs.`date`, cs.name, cs.mobile_number, cs.product_name,
                   cs.gross_sales, cs.received_amount, cs.pending_amount, cs.status
            FROM customer_sales cs JOIN branches b ON b.branch_id = cs.branch_id
            {_where(conds)} ORDER BY cs.`date` DESC, cs.sale_id DESC""", p)


def add_sale(user, branch_id, sale_date, name, mobile, product, gross):
    """Insert a sale. Returns (ok, message). received_amount is NOT supplied - triggers own it."""
    branch_id = effective_branch(user, branch_id)
    if not branch_id:
        return False, "Please select a branch."
    name, mobile = name.strip(), mobile.strip()
    if not name:
        return False, "Customer name is required."
    if not (mobile.isdigit() and 10 <= len(mobile) <= 15):
        return False, "Mobile number must contain 10-15 digits."
    if gross <= 0:
        return False, "Gross sales must be greater than zero."
    try:
        sid = execute(
            """INSERT INTO customer_sales (branch_id, `date`, name, mobile_number, product_name, gross_sales)
               VALUES (%s,%s,%s,%s,%s,%s)""",
            (branch_id, sale_date, name, mobile, product, gross))
        return True, f"Sale #{sid} recorded successfully."
    except IntegrityError as e:
        if "uq_sales_mobile" in str(e) or "Duplicate" in str(e):
            return False, "This mobile number already exists in the system."
        return False, f"Could not save sale: {e.msg}"
    except MySQLError as e:
        return False, f"Database error: {e.msg}"


# -------------------------------------------------------------------- payments
def get_open_sales_for_payment(user, branch_id=None):
    branch_id = effective_branch(user, branch_id)
    conds, p = ["cs.pending_amount > 0"], {}
    if branch_id:
        conds.append("cs.branch_id = %(b)s"); p["b"] = branch_id
    return fetch_df(
        f"""SELECT cs.sale_id, b.branch_name, cs.name, cs.mobile_number, cs.product_name,
                   cs.gross_sales, cs.received_amount, cs.pending_amount
            FROM customer_sales cs JOIN branches b ON b.branch_id = cs.branch_id
            {_where(conds)} ORDER BY cs.sale_id""", p)


def add_payment(user, sale_id, pay_date, amount, method):
    """Insert a payment split; the DB trigger updates received/pending/status."""
    sale = fetch_df("SELECT branch_id, pending_amount FROM customer_sales WHERE sale_id = %(s)s", {"s": sale_id})
    if sale.empty:
        return False, "Sale not found."
    if user["role"] == "Admin" and int(sale.iloc[0]["branch_id"]) != user["branch_id"]:
        return False, "You can only add payments for your own branch."
    if amount <= 0:
        return False, "Amount must be greater than zero."
    if amount > float(sale.iloc[0]["pending_amount"]) + 1e-9:
        return False, f"Amount exceeds the pending balance (₹{sale.iloc[0]['pending_amount']:,.2f})."
    try:
        pid = execute(
            "INSERT INTO payment_splits (sale_id, payment_date, amount_paid, payment_method) VALUES (%s,%s,%s,%s)",
            (sale_id, pay_date, amount, method))
        return True, f"Payment #{pid} recorded. Received & pending amounts were updated by the database trigger."
    except MySQLError as e:
        return False, f"Database error: {e.msg}"


def get_payments(user, branch_id=None, method=None):
    branch_id = effective_branch(user, branch_id)
    conds, p = [], {}
    if branch_id:
        conds.append("cs.branch_id = %(b)s"); p["b"] = branch_id
    if method and method != "All":
        conds.append("ps.payment_method = %(m)s"); p["m"] = method
    return fetch_df(
        f"""SELECT ps.payment_id, ps.sale_id, b.branch_name, cs.name AS customer, ps.payment_date,
                   ps.amount_paid, ps.payment_method
            FROM payment_splits ps
            JOIN customer_sales cs ON cs.sale_id = ps.sale_id
            JOIN branches b ON b.branch_id = cs.branch_id
            {_where(conds)} ORDER BY ps.payment_date DESC, ps.payment_id DESC""", p)


# ------------------------------------------------------------------- analytics
def kpis(user, branch_id=None):
    branch_id = effective_branch(user, branch_id)
    where, p = ("WHERE branch_id = %(b)s", {"b": branch_id}) if branch_id else ("", {})
    df = fetch_df(
        f"""SELECT COUNT(*) AS total_sales,
                   COALESCE(SUM(gross_sales),0)     AS gross,
                   COALESCE(SUM(received_amount),0) AS received,
                   COALESCE(SUM(pending_amount),0)  AS pending,
                   COALESCE(SUM(status='Open'),0)   AS open_sales,
                   COALESCE(SUM(status='Close'),0)  AS closed_sales
            FROM customer_sales {where}""", p).iloc[0].to_dict()
    df["pending_pct"] = (df["pending"] / df["gross"] * 100) if df["gross"] else 0.0
    df["collection_pct"] = 100 - df["pending_pct"] if df["gross"] else 0.0
    df["avg_sale"] = (df["gross"] / df["total_sales"]) if df["total_sales"] else 0.0
    return df


def branch_summary(user, branch_id=None):
    branch_id = effective_branch(user, branch_id)
    where, p = ("WHERE b.branch_id = %(b)s", {"b": branch_id}) if branch_id else ("", {})
    df = fetch_df(
        f"""SELECT b.branch_name, b.branch_admin_name,
                   COUNT(cs.sale_id)                    AS sales_count,
                   COALESCE(SUM(cs.gross_sales),0)      AS gross_sales,
                   COALESCE(SUM(cs.received_amount),0)  AS received,
                   COALESCE(SUM(cs.pending_amount),0)   AS pending,
                   COALESCE(SUM(cs.status='Open'),0)    AS open_sales
            FROM branches b LEFT JOIN customer_sales cs ON cs.branch_id = b.branch_id
            {where} GROUP BY b.branch_id, b.branch_name, b.branch_admin_name
            ORDER BY gross_sales DESC""", p)
    if not df.empty:
        df["collection_%"] = (df["received"] / df["gross_sales"].replace(0, pd.NA) * 100).astype(float).round(1)
        df["pending_%"] = (df["pending"] / df["gross_sales"].replace(0, pd.NA) * 100).astype(float).round(1)
        df["rank"] = df["gross_sales"].rank(ascending=False, method="min").astype(int)
    return df


def monthly_trend(user, branch_id=None):
    branch_id = effective_branch(user, branch_id)
    where, p = ("WHERE branch_id = %(b)s", {"b": branch_id}) if branch_id else ("", {})
    df = fetch_df(
        f"""SELECT CONCAT(YEAR(`date`), '-', LPAD(MONTH(`date`), 2, '0')) AS month,
                   COUNT(*) AS sales_count,
                   SUM(gross_sales) AS gross_sales,
                   SUM(received_amount) AS received,
                   SUM(pending_amount)  AS pending
            FROM customer_sales {where}
            GROUP BY CONCAT(YEAR(`date`), '-', LPAD(MONTH(`date`), 2, '0')) ORDER BY month""", p)
    if not df.empty:
        df["growth_%"] = df["gross_sales"].pct_change().mul(100).round(1)
    return df


def payment_method_summary(user, branch_id=None):
    branch_id = effective_branch(user, branch_id)
    where, p = ("WHERE cs.branch_id = %(b)s", {"b": branch_id}) if branch_id else ("", {})
    return fetch_df(
        f"""SELECT ps.payment_method, COUNT(*) AS payments, SUM(ps.amount_paid) AS total_collection
            FROM payment_splits ps JOIN customer_sales cs ON cs.sale_id = ps.sale_id
            {where} GROUP BY ps.payment_method ORDER BY total_collection DESC""", p)


def product_summary(user, branch_id=None):
    branch_id = effective_branch(user, branch_id)
    where, p = ("WHERE branch_id = %(b)s", {"b": branch_id}) if branch_id else ("", {})
    return fetch_df(
        f"""SELECT product_name, COUNT(*) AS sales_count, SUM(gross_sales) AS gross_sales,
                   SUM(pending_amount) AS pending
            FROM customer_sales {where} GROUP BY product_name ORDER BY gross_sales DESC""", p)


def today():
    return date.today()


# =====================================================================
# 6. UI PAGES (Streamlit)
# =====================================================================
def inr(x) -> str:
    return f"₹{float(x):,.0f}"


def branch_selector(user, key):
    """Super Admin gets a branch dropdown (All + each branch). Admin is locked to own branch.
    Returns branch_id or None (all)."""
    branches = list_branches(user)
    if user["role"] == "Admin":
        st.caption(f"Branch: **{user['branch_name']}** (your assigned branch)")
        return user["branch_id"]
    options = {"All Branches": None, **{r.branch_name: int(r.branch_id) for r in branches.itertuples()}}
    choice = st.selectbox("Branch filter", list(options), key=key)
    return options[choice]


def kpi_row(k):
    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Total Sales (count)", f"{int(k['total_sales'])}")
    c2.metric("Gross Sales", inr(k["gross"]))
    c3.metric("Received", inr(k["received"]))
    c4.metric("Pending", inr(k["pending"]))
    c5.metric("Pending %", f"{k['pending_pct']:.1f}%")


def page_dashboard(user):
    st.header("📊 Dashboard")
    bid = branch_selector(user, "dash_branch")
    k = kpis(user, bid)
    kpi_row(k)

    c1, c2, c3 = st.columns(3)
    c1.metric("Open Sales", int(k["open_sales"]))
    c2.metric("Closed Sales", int(k["closed_sales"]))
    c3.metric("Collection Rate", f"{k['collection_pct']:.1f}%")
    st.divider()

    left, right = st.columns(2)
    with left:
        st.subheader("Received vs Pending")
        fig = px.pie(names=["Received", "Pending"], values=[k["received"], k["pending"]], hole=0.5,
                     color_discrete_sequence=["#2e9e6b", "#e5534b"])
        st.plotly_chart(fig, width="stretch")
    with right:
        st.subheader("Sales Status (Open vs Close)")
        fig = px.pie(names=["Open", "Close"], values=[k["open_sales"], k["closed_sales"]], hole=0.5,
                     color_discrete_sequence=["#f0a020", "#3b7ddd"])
        st.plotly_chart(fig, width="stretch")

    trend = monthly_trend(user, bid)
    st.subheader("Monthly Gross Sales")
    if trend.empty:
        st.info("No sales data yet.")
    else:
        fig = px.bar(trend, x="month", y=["received", "pending"], barmode="stack",
                     labels={"value": "Amount (₹)", "month": "Month", "variable": ""},
                     color_discrete_sequence=["#2e9e6b", "#e5534b"])
        st.plotly_chart(fig, width="stretch")


def page_add_sale(user):
    st.header("➕ Add New Sale")
    branches = list_branches(user)

    with st.form("add_sale_form", clear_on_submit=True):
        if user["role"] == "Admin":
            st.info(f"Branch: **{user['branch_name']}** (sales can only be created for your branch)")
            branch_id = user["branch_id"]
        else:
            names = dict(zip(branches["branch_name"], branches["branch_id"]))
            branch_id = int(names[st.selectbox("Branch", list(names))])

        c1, c2 = st.columns(2)
        sale_date = c1.date_input("Sale date", value=today())
        product = c2.selectbox("Product", PRODUCTS,
                               help="DS = Data Science, DA = Data Analytics, BA = Business Analytics, FSD = Full Stack Development")
        name = c1.text_input("Customer name")
        mobile = c2.text_input("Mobile number", max_chars=15)
        gross = st.number_input("Gross sales (₹)", min_value=0.0, step=500.0, format="%.2f")
        st.caption("Received amount starts at ₹0 and is updated automatically when payments are added.")

        if st.form_submit_button("Save sale", type="primary"):
            ok, msg = add_sale(user, branch_id, sale_date, name, mobile, product, gross)
            (st.success if ok else st.error)(msg)


def page_add_payment(user):
    st.header("💳 Add Payment Split")
    if "flash" in st.session_state:
        st.success(st.session_state.pop("flash"))
    bid = branch_selector(user, "pay_branch")
    sales = get_open_sales_for_payment(user, bid)
    if sales.empty:
        st.success("🎉 No pending sales – everything is fully paid.")
        return

    labels = {
        f"#{r.sale_id} · {r.name} · {r.branch_name} · {r.product_name} · pending {inr(r.pending_amount)}": r
        for r in sales.itertuples()
    }
    chosen = labels[st.selectbox("Select sale", list(labels))]

    c1, c2, c3 = st.columns(3)
    c1.metric("Gross", inr(chosen.gross_sales))
    c2.metric("Received so far", inr(chosen.received_amount))
    c3.metric("Pending", inr(chosen.pending_amount))

    with st.form("add_payment_form", clear_on_submit=True):
        a, b, c = st.columns(3)
        pay_date = a.date_input("Payment date", value=today())
        amount = b.number_input("Amount paid (₹)", min_value=0.0, max_value=float(chosen.pending_amount),
                                value=float(chosen.pending_amount), step=500.0, format="%.2f")
        method = c.selectbox("Payment method", PAYMENT_METHODS)
        if st.form_submit_button("Record payment", type="primary"):
            ok, msg = add_payment(user, int(chosen.sale_id), pay_date, amount, method)
            if ok:
                st.session_state["flash"] = msg      # show after refresh so balances are re-read
                st.rerun()
            else:
                st.error(msg)

    st.subheader("Payment history for this sale")
    hist = get_payments(user, bid)
    st.dataframe(hist[hist["sale_id"] == chosen.sale_id], width="stretch", hide_index=True)


def page_sales_report(user):
    st.header("📄 Sales Report")
    bid = branch_selector(user, "rep_branch")
    c1, c2, c3 = st.columns(3)
    status = c1.selectbox("Status", ["All", "Open", "Close"])
    product = c2.selectbox("Product", ["All"] + PRODUCTS)
    search = c3.text_input("Search name / mobile")
    d1, d2 = st.columns(2)
    date_from = d1.date_input("From date", value=None)
    date_to = d2.date_input("To date", value=None)

    df = get_sales(user, bid, status, date_from, date_to, product, search)
    st.caption(f"{len(df)} record(s) · Gross {inr(df['gross_sales'].sum())} · "
               f"Received {inr(df['received_amount'].sum())} · Pending {inr(df['pending_amount'].sum())}")
    st.dataframe(df, width="stretch", hide_index=True)
    st.download_button("⬇️ Download CSV", df.to_csv(index=False).encode(), "sales_report.csv", "text/csv")


def page_pending_payments(user):
    st.header("⏳ Pending Payments")
    bid = branch_selector(user, "pend_branch")
    df = get_sales(user, bid, status="Open")
    df = df[df["pending_amount"] > 0].sort_values("pending_amount", ascending=False)
    k = kpis(user, bid)
    c1, c2, c3 = st.columns(3)
    c1.metric("Open sales with balance", len(df))
    c2.metric("Total pending", inr(k["pending"]))
    c3.metric("Pending collection %", f"{k['pending_pct']:.1f}%")
    threshold = st.slider("Highlight pending above (₹)", 0, 50000, 5000, 500)
    big = df[df["pending_amount"] > threshold]
    st.subheader(f"Pending > {inr(threshold)}  ({len(big)})")
    st.dataframe(big, width="stretch", hide_index=True)
    with st.expander("All pending sales"):
        st.dataframe(df, width="stretch", hide_index=True)


def page_payment_splits(user):
    st.header("🧾 Payment Splits")
    bid = branch_selector(user, "ps_branch")
    method = st.selectbox("Payment method", ["All"] + PAYMENT_METHODS)
    df = get_payments(user, bid, method)
    st.caption(f"{len(df)} payment(s) · Total {inr(df['amount_paid'].sum())}")
    st.dataframe(df, width="stretch", hide_index=True)
    st.download_button("⬇️ Download CSV", df.to_csv(index=False).encode(), "payment_splits.csv", "text/csv")


def page_analytics(user):
    st.header("📈 Insights & Reporting")
    bid = branch_selector(user, "ana_branch")
    k = kpis(user, bid)
    kpi_row(k)
    st.caption(f"Overall business revenue (gross): **{inr(k['gross'])}** · Average sale: **{inr(k['avg_sale'])}** · "
               f"Collection rate: **{k['collection_pct']:.1f}%**")

    tab1, tab2, tab3, tab4 = st.tabs(["🏢 Branch performance", "📅 Trends & growth", "💳 Payment methods", "📦 Products"])

    with tab1:
        bs = branch_summary(user, bid)
        if bs.empty:
            st.info("No data.")
        else:
            top = bs.iloc[0]
            st.success(f"🏆 Top branch: **{top['branch_name']}** with {inr(top['gross_sales'])} gross sales "
                       f"({top['collection_%']}% collected).")
            fig = px.bar(bs, x="branch_name", y=["received", "pending"], barmode="stack",
                         labels={"value": "Amount (₹)", "branch_name": "Branch", "variable": ""},
                         color_discrete_sequence=["#2e9e6b", "#e5534b"], title="Branch-wise sales comparison")
            st.plotly_chart(fig, width="stretch")
            st.dataframe(bs[["rank", "branch_name", "branch_admin_name", "sales_count", "gross_sales",
                             "received", "pending", "collection_%", "pending_%", "open_sales"]],
                         width="stretch", hide_index=True)

    with tab2:
        tr = monthly_trend(user, bid)
        if tr.empty:
            st.info("No data.")
        else:
            fig = px.line(tr, x="month", y="gross_sales", markers=True,
                          labels={"gross_sales": "Gross sales (₹)", "month": "Month"}, title="Monthly sales trend")
            st.plotly_chart(fig, width="stretch")
            g = tr.dropna(subset=["growth_%"])
            if not g.empty:
                best, worst = g.loc[g["growth_%"].idxmax()], g.loc[g["growth_%"].idxmin()]
                st.write(f"Best month-on-month growth: **{best['month']}** ({best['growth_%']:+.1f}%) · "
                         f"weakest: **{worst['month']}** ({worst['growth_%']:+.1f}%)")
            st.dataframe(tr, width="stretch", hide_index=True)

    with tab3:
        pm = payment_method_summary(user, bid)
        if pm.empty:
            st.info("No payments yet.")
        else:
            c1, c2 = st.columns(2)
            c1.plotly_chart(px.pie(pm, names="payment_method", values="total_collection", hole=0.4,
                                   title="Collection by payment method"), width="stretch")
            c2.dataframe(pm, width="stretch", hide_index=True)

    with tab4:
        ps = product_summary(user, bid)
        if not ps.empty:
            st.plotly_chart(px.bar(ps, x="product_name", y="gross_sales", text_auto=".2s",
                                   labels={"product_name": "Product", "gross_sales": "Gross sales (₹)"},
                                   title="Gross sales by product"), width="stretch")
            st.dataframe(ps, width="stretch", hide_index=True)


def page_sql_runner(user):
    st.header("🧮 Predefined SQL Queries")
    scope = "all branches" if user["role"] == "Super Admin" else f"{user['branch_name']} branch only"
    st.caption(f"Results are limited to: **{scope}**.")

    categories = ["All"] + sorted({q["category"] for q in QUERIES}, key=["Basic", "Aggregation", "Join", "Financial"].index)
    cat = st.radio("Category", categories, horizontal=True)
    pool = [q for q in QUERIES if cat == "All" or q["category"] == cat]
    labels = {f"Q{q['no']} · [{q['category']}] {q['title']}": q for q in pool}
    q = labels[st.selectbox("Choose a query", list(labels))]

    sql, params = render_query(q, user["branch_id"] if user["role"] == "Admin" else None)
    st.code(sql, language="sql")
    if st.button("▶ Execute query", type="primary"):
        try:
            df = fetch_df(sql, params)
            st.success(f"{len(df)} row(s) returned")
            st.dataframe(df, width="stretch", hide_index=True)
        except Exception as exc:  # show DB errors instead of crashing the app
            st.error(f"Query failed: {exc}")



# =====================================================================
# 7. APP ROUTING  (login, session, role-based navigation)
# =====================================================================
PAGES = {
    "📊 Dashboard": page_dashboard,
    "➕ Add Sale": page_add_sale,
    "💳 Add Payment": page_add_payment,
    "📄 Sales Report": page_sales_report,
    "⏳ Pending Payments": page_pending_payments,
    "🧾 Payment Splits": page_payment_splits,
    "📈 Insights & Reporting": page_analytics,
    "🧮 SQL Queries": page_sql_runner,
}


def login_screen():
    _, mid, _ = st.columns([1, 1.2, 1])
    with mid:
        st.title("📊 Sales Intelligence Hub")
        st.caption("Branch-Based Sales Management System")
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            submitted = st.form_submit_button("Login", type="primary", width="stretch")
        if submitted:
            if not username or not password:
                st.error("Enter both username and password.")
                return
            try:
                user = authenticate(username, password)
            except Exception as exc:
                st.error(f"Cannot reach the database: {exc}")
                return
            if user is None:
                st.error("Invalid username or password.")
            else:
                st.session_state["user"] = user
                st.rerun()


def main_app(user):
    with st.sidebar:
        st.title("📊 Sales Hub")
        st.markdown(f"**{user['username']}**  \n{user['role']} · {user['branch_name']}")
        page = st.radio("Navigation", list(PAGES), label_visibility="collapsed")
        st.divider()
        if st.button("🚪 Logout", width="stretch"):
            st.session_state.clear()
            st.rerun()
    PAGES[page](user)


def run_app():
    st.set_page_config(page_title="Sales Intelligence Hub", page_icon="📊", layout="wide")
    if "user" not in st.session_state:
        login_screen()          # nothing else is rendered until authenticated
    else:
        main_app(st.session_state["user"])


# =====================================================================
# 8. DATABASE SET-UP  (python app.py setup [--reset])
# =====================================================================
DB_NAME = DB_CONFIG["database"]

DEMO_USERS = [  # username, password, role, branch_name, email
    ("superadmin", "Super@123", "Super Admin", None, "superadmin@salesinsight.com"),
    ("chennai_admin", "Admin@123", "Admin", "Chennai", "chennai.admin@salesinsight.com"),
    ("delhi_admin", "Admin@123", "Admin", "Delhi", "delhi.admin@salesinsight.com"),
    ("mumbai_admin", "Admin@123", "Admin", "Mumbai", "mumbai.admin@salesinsight.com"),
    ("bengaluru_admin", "Admin@123", "Admin", "Bengaluru", "bengaluru.admin@salesinsight.com"),
    ("hyderabad_admin", "Admin@123", "Admin", "Hyderabad", "hyderabad.admin@salesinsight.com"),
]


def split_statements(text: str):
    """Split a .sql script into statements, honouring DELIMITER commands."""
    delimiter, buf, out = ";", [], []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.upper().startswith("DELIMITER "):
            delimiter = stripped.split(None, 1)[1]
            continue
        if not stripped or stripped.startswith("--"):
            continue
        buf.append(line)
        if stripped.endswith(delimiter):
            stmt = "\n".join(buf).rstrip()
            out.append(stmt[: -len(delimiter)].rstrip())
            buf = []
    if buf:
        out.append("\n".join(buf))
    return out


def run_script(cur, filename: str):
    for stmt in split_statements((SQL_DIR / filename).read_text(encoding="utf-8")):
        cur.execute(stmt)
    print(f"  ok  {filename}")


def setup_main(argv):
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true", help="drop the database first")
    args = ap.parse_args(argv)

    conn = get_connection(with_database=False)
    cur = conn.cursor()
    cur.execute("SHOW DATABASES LIKE %s", (DB_NAME,))
    if cur.fetchone():
        if not args.reset:
            sys.exit(f"Database '{DB_NAME}' already exists. Re-run with --reset to rebuild it.")
        cur.execute(f"DROP DATABASE {DB_NAME}")
        print(f"  dropped database {DB_NAME}")

    for f in ("01_schema.sql", "02_triggers.sql", "03_sample_data.sql"):
        run_script(cur, f)
        conn.commit()

    cur.execute(f"USE {DB_NAME}")
    cur.execute("SELECT branch_id, branch_name FROM branches")
    ids = {name: bid for bid, name in cur.fetchall()}
    for username, pwd, role, branch, email in DEMO_USERS:
        cur.execute(
            "INSERT INTO users (username, password, branch_id, role, email) VALUES (%s,%s,%s,%s,%s)",
            (username, hash_password(pwd), ids.get(branch), role, email),
        )
    conn.commit()
    cur.close()
    conn.close()

    print("\nDatabase ready. Demo logins:")
    for u, p, r, b, _ in DEMO_USERS:
        print(f"  {u:<16} / {p:<10} ({r}{', ' + b if b else ''})")



# =====================================================================
# ENTRY POINT
# =====================================================================
if len(sys.argv) > 1 and sys.argv[1] == "setup":
    setup_main(sys.argv[2:])          # python app.py setup [--reset]
else:
    run_app()                         # streamlit run app.py
