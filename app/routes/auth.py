# app/routes/auth.py
from flask import Blueprint, render_template, request, redirect, url_for, session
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
            user = User(username=username, password=password)  # plaintext — sẽ là lỗ hổng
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
        user = User.query.filter_by(username=username, password=password).first()
        if user:
            session["user_id"] = user.id
            session["username"] = user.username
            session["role"] = user.role
            return redirect(url_for("ui_students.ui_list_students"))
        error = "Invalid username or password."
        return render_template("auth/login.html", error=error), 401
    return render_template("auth/login.html", error=error)            # GET: 200


@auth_bp.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))