
from flask import Flask, jsonify, request, session, redirect, send_from_directory
import sqlite3, os, hashlib, hmac
from functools import wraps

BASE=os.path.dirname(__file__)
DB=os.path.join(BASE,"visualfoot.db")
app=Flask(__name__, static_folder="static")
app.secret_key=os.environ.get("VISUALFOOT_SECRET","change-this-secret-in-production")

def db():
    c=sqlite3.connect(DB)
    c.row_factory=sqlite3.Row
    c.execute("PRAGMA foreign_keys=ON")
    return c

def hash_password(password,salt=None):
    salt=salt or os.urandom(16).hex()
    digest=hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),200_000).hex()
    return f"pbkdf2_sha256$200000${salt}${digest}"

def verify_password(password,stored):
    try:
        _,iters,salt,digest=stored.split("$",3)
        calc=hashlib.pbkdf2_hmac("sha256",password.encode(),salt.encode(),int(iters)).hex()
        return hmac.compare_digest(calc,digest)
    except Exception:
        return False

def admin_required(fn):
    @wraps(fn)
    def wrapper(*args,**kwargs):
        if not session.get("admin_id"):
            return jsonify(error="Não autenticado"),401
        return fn(*args,**kwargs)
    return wrapper

@app.get("/")
def public():
    return send_from_directory("static","index.html")

@app.get("/admin")
def admin():
    return send_from_directory("static","admin.html")

@app.post("/api/auth/login")
def login():
    data=request.json or {}
    email=data.get("email","").strip().lower()
    password=data.get("password","")
    c=db()
    row=c.execute("SELECT * FROM admins WHERE lower(email)=? AND active=1",(email,)).fetchone()
    if not row or not verify_password(password,row["password_hash"]):
        c.close()
        return jsonify(error="Credenciais inválidas"),401
    session.clear()
    session["admin_id"]=row["id"]
    session["role"]=row["role"]
    session["name"]=row["name"]
    c.execute("INSERT INTO audit_log(admin_id,action,details) VALUES(?,?,?)",(row["id"],"login","Entrada no painel"))
    c.commit(); c.close()
    return jsonify(ok=True,name=row["name"],role=row["role"])

@app.post("/api/auth/logout")
def logout():
    session.clear()
    return jsonify(ok=True)

@app.get("/api/auth/me")
def me():
    if not session.get("admin_id"):
        return jsonify(authenticated=False)
    return jsonify(authenticated=True,name=session.get("name"),role=session.get("role"))

@app.get("/api/admin/audit")
@admin_required
def audit():
    c=db()
    rows=c.execute("""SELECT a.created_at,a.action,a.entity_type,a.entity_id,a.details,
                      ad.name admin_name FROM audit_log a LEFT JOIN admins ad ON ad.id=a.admin_id
                      ORDER BY a.id DESC LIMIT 50""").fetchall()
    c.close()
    return jsonify([dict(x) for x in rows])

@app.get("/api/live")
def live():
    c=db()
    rows=c.execute("""
      SELECT m.id,m.status,m.minute,m.home_score,m.away_score,
             h.name home_name,a.name away_name,co.name competition
      FROM matches m
      JOIN teams h ON h.id=m.home_team_id JOIN teams a ON a.id=m.away_team_id
      JOIN competitions co ON co.id=m.competition_id
      WHERE m.status='live' ORDER BY m.id DESC
    """).fetchall()
    out=[]
    for r in rows:
        ev=c.execute("""SELECT id,minute,event_type,description,team_id,player_id
                        FROM match_events WHERE match_id=? AND cancelled=0
                        ORDER BY minute DESC,id DESC""",(r["id"],)).fetchall()
        x=dict(r); x["events"]=[dict(e) for e in ev]; out.append(x)
    c.close(); return jsonify(out)

@app.get("/api/matches")
def matches():
    c=db()
    rows=c.execute("""SELECT m.id,m.status,m.minute,m.home_score,m.away_score,
                      m.scheduled_at,h.name home_name,a.name away_name,co.name competition
                      FROM matches m JOIN teams h ON h.id=m.home_team_id
                      JOIN teams a ON a.id=m.away_team_id JOIN competitions co ON co.id=m.competition_id
                      ORDER BY COALESCE(m.scheduled_at,''),m.id""").fetchall()
    c.close(); return jsonify([dict(x) for x in rows])

@app.post("/api/match/<int:mid>/goal")
@admin_required
def goal(mid):
    data=request.json or {}
    side=data.get("side")
    minute=int(data.get("minute",0))
    desc=data.get("description","Golo")
    if side not in ("home","away"): return jsonify(error="Equipa inválida"),400
    c=db()
    m=c.execute("SELECT * FROM matches WHERE id=?",(mid,)).fetchone()
    if not m: c.close(); return jsonify(error="Jogo não encontrado"),404
    col="home_score" if side=="home" else "away_score"
    team=m["home_team_id"] if side=="home" else m["away_team_id"]
    c.execute(f"UPDATE matches SET {col}={col}+1,status='live',minute=? WHERE id=?",(minute,mid))
    c.execute("""INSERT INTO match_events(match_id,event_type,minute,team_id,description)
                 VALUES(?,?,?,?,?)""",(mid,"goal",minute,team,desc))
    c.execute("INSERT INTO audit_log(admin_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)",
              (session["admin_id"],"goal","match",mid,f"{side} {minute}' {desc}"))
    c.commit(); c.close()
    return jsonify(ok=True)

@app.post("/api/match/<int:mid>/event")
@admin_required
def event(mid):
    data=request.json or {}
    et=data.get("event_type")
    if et not in ("yellow","red","substitution","info"):
        return jsonify(error="Evento inválido"),400
    minute=int(data.get("minute",0))
    desc=data.get("description","")
    team_id=data.get("team_id")
    c=db()
    c.execute("""INSERT INTO match_events(match_id,event_type,minute,team_id,player_id,
                 related_player_id,description) VALUES(?,?,?,?,?,?,?)""",
              (mid,et,minute,team_id,data.get("player_id"),data.get("related_player_id"),desc))
    c.execute("UPDATE matches SET status='live',minute=? WHERE id=?",(minute,mid))
    c.execute("INSERT INTO audit_log(admin_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)",
              (session["admin_id"],et,"match",mid,desc))
    c.commit(); c.close()
    return jsonify(ok=True)

@app.post("/api/match/<int:mid>/status")
@admin_required
def status(mid):
    data=request.json or {}; st=data.get("status")
    if st not in ("scheduled","live","halftime","finished"):
        return jsonify(error="Estado inválido"),400
    minute=int(data.get("minute",0))
    c=db(); c.execute("UPDATE matches SET status=?,minute=? WHERE id=?",(st,minute,mid))
    c.execute("INSERT INTO audit_log(admin_id,action,entity_type,entity_id,details) VALUES(?,?,?,?,?)",
              (session["admin_id"],"status","match",mid,st))
    c.commit(); c.close()
    return jsonify(ok=True)

@app.post("/api/admin/change-password")
@admin_required
def change_password():
    data=request.json or {}
    current=data.get("current",""); new=data.get("new","")
    if len(new)<10:return jsonify(error="A nova palavra-passe deve ter pelo menos 10 caracteres"),400
    c=db(); row=c.execute("SELECT password_hash FROM admins WHERE id=?",(session["admin_id"],)).fetchone()
    if not verify_password(current,row["password_hash"]):
        c.close(); return jsonify(error="Palavra-passe actual incorrecta"),400
    c.execute("UPDATE admins SET password_hash=? WHERE id=?",(hash_password(new),session["admin_id"]))
    c.execute("INSERT INTO audit_log(admin_id,action,details) VALUES(?,?,?)",(session["admin_id"],"change_password","Palavra-passe alterada"))
    c.commit(); c.close()
    return jsonify(ok=True)

if __name__=="__main__":
    app.run(host="0.0.0.0",port=5000,debug=True)
