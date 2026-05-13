# app/models.py
from app.extensions import db

class Student(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    age = db.Column(db.Integer, nullable=False)
    major = db.Column(db.String(100), nullable=False)

    def to_dict(self):
        return {"id": self.id, "name": self.name, "age": self.age, "major": self.major}

class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), nullable=False, unique=True)
    password = db.Column(db.String(200), nullable=False)  # sẽ lưu plaintext ở nhánh vulnerable
    role = db.Column(db.String(20), default="student")    # "admin" hoặc "student"

    def to_dict(self):
        return {"id": self.id, "username": self.username, "role": self.role}