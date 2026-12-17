"""Secure Insurance Analytics: a simple base project.
Run with:  streamlit run app.py
"""
import hashlib
import hmac
import os
import random
import secrets
import sqlite3
import time
from contextlib import closing

import pandas as pd
import streamlit as st
from cryptography.fernet import Fernet

DB_FILE = "insurance.db"
KEY_FILE = "secret.key"
MAX_ATTEMPTS = 5
LOCK_SECONDS = 300
SESSION_SECONDS = 900
ROLES = ["admin", "analyst", "agent"]


# ---------- Security ----------
def get_cipher():
    """Use the key from the environment, or create a local key file once."""
    key = os.getenv("INSURANCE_KEY")
    if not key:
        if not os.path.exists(KEY_FILE):
            with open(KEY_FILE, "wb") as f:
                f.write(Fernet.generate_key())
        with open(KEY_FILE, "rb") as f:
            key = f.read()
    return Fernet(key)


def encrypt(text):
    return get_cipher().encrypt(text.encode()).decode()


def decrypt(token):
    return get_cipher().decrypt(token.encode()).decode()


def hash_password(password, salt=None):
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)
    return salt.hex(), digest.hex()


def mask(value, visible=2):
    return "*" * max(len(value) - visible, 0) + value[-visible:]


# ---------- Database ----------
def query(sql, params=(), fetch=False):
    """All SQL is parameterised, which prevents SQL injection."""
    with closing(sqlite3.connect(DB_FILE)) as con, con:
        cur = con.execute(sql, params)
        return cur.fetchall() if fetch else None


def audit(user, action):
    query("INSERT INTO audit VALUES (datetime('now'), ?, ?)", (user, action))


def init_db():
    query("""CREATE TABLE IF NOT EXISTS users(
        username TEXT PRIMARY KEY, salt TEXT, hash TEXT, role TEXT,
        attempts INTEGER DEFAULT 0, locked_until REAL DEFAULT 0)""")
    query("""CREATE TABLE IF NOT EXISTS policies(
        id INTEGER PRIMARY KEY, name TEXT, phone TEXT, age INTEGER,
        type TEXT, premium REAL, claim REAL)""")
    query("CREATE TABLE IF NOT EXISTS audit(time TEXT, user TEXT, action TEXT)")
    if query("SELECT COUNT(*) FROM policies", fetch=True)[0][0] == 0:
        seed_data()


def seed_data(n=100):
    """Made-up sample records for the demo."""
    rng = random.Random(42)
    for i in range(1, n + 1):
        premium = rng.randint(5000, 40000)
        claim = rng.choice([0, 0, 0, rng.randint(2000, 90000)])
        add_policy(f"Customer {i}", f"9{rng.randint(10**8, 10**9 - 1)}",
                   rng.randint(21, 70),
                   rng.choice(["Health", "Motor", "Life", "Home"]),
                   premium, claim)


def add_policy(name, phone, age, ptype, premium, claim):
    query("INSERT INTO policies(name, phone, age, type, premium, claim) "
          "VALUES (?,?,?,?,?,?)",
          (encrypt(name), encrypt(phone), age, ptype, premium, claim))


def create_user(username, password, role):
    salt, digest = hash_password(password)
    query("INSERT INTO users(username, salt, hash, role) VALUES (?,?,?,?)",
          (username, salt, digest, role))


def authenticate(username, password):
    rows = query("SELECT salt, hash, role, attempts, locked_until FROM users "
                 "WHERE username=?", (username,), fetch=True)
    if not rows:
        return None
    salt, digest, role, attempts, locked_until = rows[0]
    if time.time() < locked_until:
        return None
    if hmac.compare_digest(hash_password(password, bytes.fromhex(salt))[1], digest):
        query("UPDATE users SET attempts=0 WHERE username=?", (username,))
        audit(username, "login")
        return role
    attempts += 1
    lock = time.time() + LOCK_SECONDS if attempts >= MAX_ATTEMPTS else 0
    query("UPDATE users SET attempts=?, locked_until=? WHERE username=?",
          (0 if lock else attempts, lock, username))
    audit(username, "failed login")
    return None


# ---------- Pages ----------
def user_form(key, roles):
    with st.form(key, clear_on_submit=True):
        username = st.text_input("Username").strip()
        password = st.text_input("Password (at least 10 characters)", type="password")
        role = st.selectbox("Role", roles)
        if st.form_submit_button("Create user"):
            if not username or len(password) < 10:
                st.error("Enter a username and a password of 10 or more characters.")
                return False
            try:
                create_user(username, password, role)
            except sqlite3.IntegrityError:
                st.error("That username already exists.")
                return False
            st.success("User created.")
            return True
    return False


def login_page():
    with st.form("login"):
        username = st.text_input("Username").strip()
        password = st.text_input("Password", type="password")
        if st.form_submit_button("Log in"):
            role = authenticate(username, password)
            if role:
                st.session_state.update(user=username, role=role, seen=time.time())
                st.rerun()
            st.error("Login failed. Check your details or try again in 5 minutes.")


def dashboard():
    df = pd.DataFrame(
        query("SELECT age, type, premium, claim FROM policies", fetch=True),
        columns=["age", "type", "premium", "claim"])
    premium, claims = df.premium.sum(), df.claim.sum()

    a, b, c = st.columns(3)
    a.metric("Policies", len(df))
    b.metric("Total premium", f"₹{premium:,.0f}")
    c.metric("Loss ratio", f"{claims / premium:.0%}" if premium else "0%")

    st.subheader("Premium and claims by policy type")
    st.bar_chart(df.groupby("type")[["premium", "claim"]].sum(), stack=False)

    st.subheader("Claim frequency by age group")
    groups = pd.cut(df.age, [17, 30, 45, 60, 120],
                    labels=["18-30", "31-45", "46-60", "60+"])
    st.bar_chart((df.claim > 0).groupby(groups, observed=False).mean())


def records():
    admin = st.session_state.role == "admin"
    rows = query("SELECT id, name, phone, age, type, premium, claim FROM policies",
                 fetch=True)
    data = []
    for pid, name, phone, age, ptype, premium, claim in rows:
        name, phone = decrypt(name), decrypt(phone)
        if not admin:
            name, phone = mask(name), mask(phone)
        data.append([pid, name, phone, age, ptype, premium, claim,
                     "High" if claim > 2 * premium else "Normal"])
    st.dataframe(pd.DataFrame(data, columns=[
        "ID", "Name", "Phone", "Age", "Type", "Premium", "Claim", "Risk"]),
        hide_index=True)


def new_policy():
    with st.form("policy", clear_on_submit=True):
        name = st.text_input("Customer name").strip()
        phone = st.text_input("Phone (10 digits)").strip()
        age = st.number_input("Age", 18, 100, 30)
        ptype = st.selectbox("Policy type", ["Health", "Motor", "Life", "Home"])
        premium = st.number_input("Premium", 1.0, value=10000.0)
        claim = st.number_input("Claim amount", 0.0)
        if st.form_submit_button("Save policy"):
            if name and len(phone) == 10 and phone.isdigit():
                add_policy(name, phone, age, ptype, premium, claim)
                audit(st.session_state.user, "added policy")
                st.success("Policy saved.")
            else:
                st.error("Enter a name and a 10-digit phone number.")


def admin_page():
    st.subheader("Add user")
    if user_form("add_user", ROLES):
        audit(st.session_state.user, "created user")
    st.subheader("Audit log")
    log = query("SELECT * FROM audit ORDER BY time DESC LIMIT 100", fetch=True)
    st.dataframe(pd.DataFrame(log, columns=["Time (UTC)", "User", "Action"]),
                 hide_index=True)


# Each role sees only the pages listed here.
PAGES = {
    "admin": {"Dashboard": dashboard, "Records": records,
              "New policy": new_policy, "Admin": admin_page},
    "analyst": {"Dashboard": dashboard, "Records": records},
    "agent": {"Records": records, "New policy": new_policy},
}


def main():
    st.set_page_config(page_title="Secure Insurance Analytics", layout="wide")
    st.title("Secure Insurance Analytics")
    init_db()

    if not query("SELECT 1 FROM users", fetch=True):
        st.info("First run: create the administrator account.")
        if user_form("setup", ["admin"]):
            st.rerun()
        return

    if "user" in st.session_state:
        if time.time() - st.session_state.seen > SESSION_SECONDS:
            st.session_state.clear()
            st.warning("Session expired. Log in again.")
    if "user" not in st.session_state:
        login_page()
        return

    st.session_state.seen = time.time()
    st.sidebar.write(f"{st.session_state.user} ({st.session_state.role})")
    pages = PAGES[st.session_state.role]
    choice = st.sidebar.radio("Menu", list(pages))
    if st.sidebar.button("Log out"):
        audit(st.session_state.user, "logout")
        st.session_state.clear()
        st.rerun()
    pages[choice]()


main()
