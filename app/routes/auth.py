from flask import Blueprint, render_template, request, redirect, url_for, session
from flask_bcrypt import generate_password_hash, check_password_hash
from app.extensions import db
from app.models import User

auth_bp = Blueprint("auth", __name__)

@auth_bp.route("/register", methods=["GET", "POST"])
def register():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        if User.query.filter_by(username=username).first():
            error = "Username already exists."
        else:
            hashed = generate_password_hash(password).decode("utf-8")
            user = User(username=username, password=hashed)
            db.session.add(user)
            db.session.commit()
            return redirect(url_for("auth.login"))
    return render_template("auth/register.html", error=error)

@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "").strip()
        user = User.query.filter_by(username=username).first()
        if not user or not check_password_hash(user.password, password):
            error = "Invalid username or password."
        else:
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            return redirect(url_for("ui_students.ui_list_students"))
        return render_template("auth/login.html", error=error), 401
    return render_template("auth/login.html", error=error)

@auth_bp.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))