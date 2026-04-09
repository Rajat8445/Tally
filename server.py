from flask import Flask, request
import sqlite3, random, hashlib, hmac
from datetime import datetime, timedelta
import razorpay

app = Flask(__name__)

RAZORPAY_SECRET = "WEBHOOK_SECRET"

client = razorpay.Client(auth=("KEY_ID","KEY_SECRET"))

PLANS = {
    "basic": {"amount": 249, "days": 15},
    "standard": {"amount": 499, "days": 30},
    "pro": {"amount": 1399, "days": 90}
}

def db():
    return sqlite3.connect("users.db")

# ---------------- RATE LIMIT ---------------- #

otp_limit = {}

def check_limit(mobile):
    now = datetime.now()

    if mobile not in otp_limit:
        otp_limit[mobile] = []

    otp_limit[mobile] = [t for t in otp_limit[mobile] if now - t < timedelta(minutes=5)]

    if len(otp_limit[mobile]) >= 5:
        return False

    otp_limit[mobile].append(now)
    return True

# ---------------- OTP ---------------- #

@app.route("/send-otp", methods=["POST"])
def send_otp():
    mobile = request.json["mobile"]

    if not check_limit(mobile):
        return {"status": "too_many_requests"}

    otp = str(random.randint(100000,999999))

    conn = db()
    cur = conn.cursor()

    cur.execute("CREATE TABLE IF NOT EXISTS otp (mobile TEXT, code TEXT, time TEXT)")
    cur.execute("DELETE FROM otp WHERE time < datetime('now','-10 minutes')")
    cur.execute("INSERT INTO otp VALUES (?,?,datetime('now'))",(mobile,otp))

    conn.commit()

    print("OTP:", otp)

    return {"status":"sent"}

@app.route("/verify-otp", methods=["POST"])
def verify():
    d = request.json

    conn = db()
    cur = conn.cursor()

    cur.execute("CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY, username TEXT, mobile TEXT, expiry TEXT, device_id TEXT)")

    cur.execute("SELECT code,time FROM otp WHERE mobile=? ORDER BY ROWID DESC LIMIT 1",(d["mobile"],))
    r = cur.fetchone()

    if not r:
        return {"status":"invalid"}

    code,time_db = r
    time_db = datetime.strptime(time_db,"%Y-%m-%d %H:%M:%S")

    if datetime.now() - time_db > timedelta(minutes=5):
        return {"status":"expired"}

    if code != d["otp"]:
        return {"status":"invalid"}

    cur.execute("SELECT device_id FROM users WHERE username=?", (d["mobile"],))
    u = cur.fetchone()

    if not u:
        cur.execute("INSERT INTO users VALUES (NULL,?,?,?,?)",
                    (d["mobile"],d["mobile"],"2000-01-01",""))
        conn.commit()
        return {"status":"success"}

    saved = u[0]

    if saved and saved != d["device_id"]:
        return {"status":"device_locked"}

    if not saved:
        cur.execute("UPDATE users SET device_id=? WHERE username=?",
                    (d["device_id"],d["mobile"]))
        conn.commit()

    return {"status":"success"}

# ---------------- LOGOUT ---------------- #

@app.route("/logout", methods=["POST"])
def logout():
    u = request.json["username"]

    conn = db()
    cur = conn.cursor()

    cur.execute("UPDATE users SET device_id='' WHERE username=?", (u,))
    conn.commit()

    return {"status":"ok"}

# ---------------- HASH API ---------------- #

@app.route("/hash")
def get_hash():
    import hashlib

    with open("app.exe", "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

# ---------------- PAYMENT ---------------- #

@app.route("/create-order", methods=["POST"])
def order():
    d = request.json
    plan = PLANS[d["plan"]]

    o = client.order.create({
        "amount": plan["amount"],
        "currency": "INR",
        "receipt": d["username"],
        "notes": {"username": d["username"], "plan": d["plan"]}
    })

    return {"order_id": o["id"]}

@app.route("/webhook", methods=["POST"])
def webhook():
    body = request.data
    sig = request.headers.get("X-Razorpay-Signature")

    expected = hmac.new(RAZORPAY_SECRET.encode(), body, hashlib.sha256).hexdigest()

    if sig != expected:
        return {"error":"invalid"}

    data = request.json

    if data["event"]=="payment.captured":
        p = data["payload"]["payment"]["entity"]

        pid = p["id"]
        user = p["notes"]["username"]
        plan = p["notes"]["plan"]

        conn = db()
        cur = conn.cursor()

        cur.execute("CREATE TABLE IF NOT EXISTS payments (pid TEXT)")
        cur.execute("SELECT * FROM payments WHERE pid=?", (pid,))
        if cur.fetchone():
            return {"status":"duplicate"}

        cur.execute("INSERT INTO payments VALUES (?)", (pid,))

        days = PLANS[plan]["days"]
        new_exp = datetime.now() + timedelta(days=days)

        cur.execute("UPDATE users SET expiry=? WHERE username=?",
                    (new_exp.strftime("%Y-%m-%d"), user))

        conn.commit()

    return {"status":"ok"}

@app.errorhandler(Exception)
def handle_error(e):
    return {"error": str(e)}

app.run(host="0.0.0.0", port=5000)