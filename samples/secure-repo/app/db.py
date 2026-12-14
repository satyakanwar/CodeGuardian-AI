"""Data access layer (parameterised queries)."""
import sqlite3

from app.config import DATABASE_PATH


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


def find_user(username):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT id, username, email FROM users WHERE username = ?", (username,))
    return cur.fetchone()


def search_orders(customer_id, status):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT * FROM orders WHERE customer_id = ? AND status = ?", (customer_id, status))
    return cur.fetchall()


def count_users():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    return cur.fetchone()[0]
