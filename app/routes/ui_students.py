from flask import Blueprint, render_template, request, redirect, url_for, session
from app.extensions import db
from app.models import Student
from functools import wraps

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        return f(*args, **kwargs)
    return decorated

ui_students_bp = Blueprint("ui_students", __name__)

@ui_students_bp.get("/students")
@login_required
def ui_list_students():
    students = Student.query.order_by(Student.id.desc()).all()
    return render_template("students/list.html", students=students)

@ui_students_bp.route("/students/create", methods=["GET", "POST"])
@login_required
def ui_create_student():
    if request.method == "POST":
        s = Student(
            name=request.form.get("name", "").strip(),
            age=int(request.form.get("age", "0")),
            major=request.form.get("major", "").strip(),
        )
        db.session.add(s)
        db.session.commit()
        return redirect(url_for("ui_students.ui_list_students"))
    return render_template("students/create.html")

@ui_students_bp.route("/students/<int:student_id>/edit", methods=["GET", "POST"])
@login_required
def ui_edit_student(student_id):
    student = Student.query.get_or_404(student_id)
    if request.method == "POST":
        student.name = request.form.get("name", "").strip()
        student.age = int(request.form.get("age", student.age))
        student.major = request.form.get("major", "").strip()
        db.session.commit()
        return redirect(url_for("ui_students.ui_list_students"))
    return render_template("students/edit.html", student=student)

@ui_students_bp.post("/students/<int:student_id>/delete")
@login_required
def ui_delete_student(student_id):
    student = Student.query.get_or_404(student_id)
    db.session.delete(student)
    db.session.commit()
    return redirect(url_for("ui_students.ui_list_students"))


@ui_students_bp.get("/students/<int:student_id>")
@login_required
def ui_view_student(student_id):
    # VULN: IDOR - không check session, ai cũng xem được
    student = Student.query.get_or_404(student_id)
    return render_template("students/detail.html", student=student)