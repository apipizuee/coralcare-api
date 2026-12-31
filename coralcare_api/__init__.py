"""CoralCare application server (Flask)."""
import os
from flask import Flask, jsonify

from .classifier import load_classifier
from .db import close_db, migrate
from .routes import api
from .security import RateLimiter, security_headers
from .sst import get_sst

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _default_model():
    """Prefer the fine-tuned model (v2), then the improved and group-split models, then the earlier model files."""
    for name in ("coralcare_mobilenetv2_finetuned.h5", "coralcare_mobilenetv2_improved.h5", "coralcare_mobilenetv2_groupsplit.h5", "coralcare_mobilenetv2.h5", "coralcare_mobilenetv2.keras"):
        path = os.path.join(HERE, "model", name)
        if os.path.exists(path):
            return path
    return os.path.join(HERE, "model", "coralcare_mobilenetv2.h5")


def _seed_admin(url, password):
    """Create the 'admin' account when the database has no administrator yet."""
    from werkzeug.security import generate_password_hash
    from .db import Database
    db = Database(url)
    try:
        if not db.query("SELECT admin_id FROM admin LIMIT 1", one=True):
            db.execute("INSERT INTO admin (username, password, role) VALUES (?, ?, 'admin')",
                       ("admin", generate_password_hash(password)))
            db.commit()
    finally:
        db.close()


def create_app(overrides=None):
    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=os.environ.get("CORALCARE_SECRET", "change-this-secret-in-production-please"),
        DATABASE_URL=os.environ.get("DATABASE_URL", "mysql://root:@localhost:3306/coralcare"),
        UPLOAD_DIR=os.environ.get("UPLOAD_DIR", os.path.join(HERE, "uploads")),
        MODEL_PATH=os.environ.get("MODEL_PATH", _default_model()),
        CLASS_MAP_PATH=os.environ.get("CLASS_MAP_PATH", os.path.join(HERE, "model", "class_indices.json")),
        MODEL_STUB=os.environ.get("MODEL_STUB", "0") == "1",
        TOKEN_HOURS=int(os.environ.get("TOKEN_HOURS", "72")),
        MAX_CONTENT_LENGTH=10 * 1024 * 1024,  # 10 MB upload limit
        IMAGE_DB=os.environ.get("IMAGE_DB", "0") == "1",        # also keep photos in the database (cloud hosting)
        TRUSTED_PROXIES=int(os.environ.get("TRUSTED_PROXIES", "0")),
        ADMIN_PASSWORD=os.environ.get("ADMIN_PASSWORD", ""),     # creates the first administrator on a new database
    )
    if overrides:
        app.config.update(overrides)

    try:
        migrate(app.config["DATABASE_URL"])
    except Exception as e:  # the server still starts; errors appear when the database is used
        app.logger.warning("Database migration skipped: %s", e)
    if app.config["ADMIN_PASSWORD"]:
        try:
            _seed_admin(app.config["DATABASE_URL"], app.config["ADMIN_PASSWORD"])
        except Exception as e:
            app.logger.warning("Administrator not created: %s", e)
    app.extensions["classifier"] = load_classifier(app.config)
    app.extensions["sst"] = app.config.get("SST_FUNC", get_sst)
    app.extensions["rate_limiter"] = RateLimiter()
    if app.config["SECRET_KEY"].startswith("change-this") or len(app.config["SECRET_KEY"]) < 32:
        app.logger.warning("CORALCARE_SECRET is missing or short: set a long random secret before deployment.")
    app.register_blueprint(api)
    app.after_request(security_headers)
    app.teardown_appcontext(close_db)

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify(error="Image is too large (maximum 10 MB)."), 413

    @app.errorhandler(404)
    def not_found(_e):
        return jsonify(error="Not found."), 404

    @app.errorhandler(405)
    def bad_method(_e):
        return jsonify(error="Method not allowed."), 405

    return app
