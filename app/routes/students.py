# app/routes/students.py
from flask import Blueprint, request, jsonify
from app.extensions import db
from app.models import Student
from sqlalchemy import text

students_bp = Blueprint("students", __name__)

@students_bp.post("/students")
def add_student():
    data = request.get_json() or {}
    student = Student(
        name=data.get("name", "").strip(),
        age=int(data.get("age", 0)),
        major=data.get("major", "").strip(),
    )
    db.session.add(student)
    db.session.commit()
    return jsonify({"data": student.to_dict()}), 201

@students_bp.get("/students")
def get_students():
    students = Student.query.order_by(Student.id.desc()).all()
    return jsonify({"data": [s.to_dict() for s in students]})

@students_bp.put("/students/<int:id>")
def update_student(id):
    data = request.get_json() or {}
    student = Student.query.get_or_404(id)
    student.name = data.get("name", student.name).strip()
    student.age = int(data.get("age", student.age))
    student.major = data.get("major", student.major).strip()
    db.session.commit()
    return jsonify({"data": student.to_dict()})

@students_bp.delete("/students/<int:id>")
def delete_student(id):
    student = Student.query.get_or_404(id)
    db.session.delete(student)
    db.session.commit()
    return jsonify({"message": "Student deleted"})


@students_bp.get("/students/search")
def search_students():
    q = request.args.get("q", "")
    # VULN: SQLi via raw string concatenation
    result = db.session.execute(
        text("SELECT * FROM student WHERE name LIKE :q"),
        {"q": f"%{q}%"}
    ).fetchall()
    return jsonify({"data": [dict(r._mapping) for r in result]})