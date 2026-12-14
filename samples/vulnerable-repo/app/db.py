"""Data access layer."""
import sqlite3

from app.config import DATABASE_PATH


def get_connection():
    return sqlite3.connect(DATABASE_PATH)


def find_user(username):
    conn = get_connection()
    cur = conn.cursor()
    # VULN: SQL injection - query built with an f-string
    cur.execute(f"SELECT id, username, email FROM users WHERE username = '{username}'")
    return cur.fetchone()


def search_orders(customer_id, status):
    conn = get_connection()
    cur = conn.cursor()
    query = "SELECT * FROM orders WHERE customer_id = " + customer_id + " AND status = '" + status + "'"
    cur.execute(query)
    return cur.fetchall()


def count_users():
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    return cur.fetchone()[0]
