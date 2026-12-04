import os
from flask import Flask


def create_app():
    app = Flask(__name__)
    app.config.update(
        DEBUG=False,
        TESTING=False,
        SECRET_KEY=os.environ.get("APP_SECRET_KEY"),
        MAX_CONTENT_LENGTH=16 * 1024,
    )

    @app.get("/health")
    def health():
        return {"status": "ok"}

    @app.get("/")
    def index():
        return {"project": "Topic 06", "message": "DevSecOps lab"}

    return app
