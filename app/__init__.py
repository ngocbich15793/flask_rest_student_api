from flask import Flask
from .extensions import db
from dotenv import load_dotenv
load_dotenv()
from app.logging_middleware import register_logging


def create_app(config_object="config.Config"):
    app = Flask(
        __name__,
        instance_relative_config=True,
        template_folder="templates",
        static_folder="static",
    )
    register_logging(app)
    app.config.from_object(config_object)

    db.init_app(app)

    from .routes.students import students_bp
    from .routes.ui_students import ui_students_bp
    from .routes.auth import auth_bp

    app.register_blueprint(students_bp, url_prefix="/api")
    app.register_blueprint(ui_students_bp, url_prefix="/ui")
    app.register_blueprint(auth_bp, url_prefix="/ui")

    with app.app_context():
        db.create_all()

    print("DB =", app.config["SQLALCHEMY_DATABASE_URI"])

    return app
