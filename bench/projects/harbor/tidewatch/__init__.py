"""A Flask test-client interface to an offline field session."""

from flask import Flask, g
from werkzeug.exceptions import HTTPException

from . import catalog, dispatch, journals, planning, schedule, surveys


def open_console(session, badge):
    observer = session.office.observers[badge]
    app = Flask(__name__, static_folder=None)
    app.config.update(TESTING=True, MAX_CONTENT_LENGTH=128 * 1024)
    app.extensions["field_office"] = session

    @app.before_request
    def identify():
        g.observer = observer

    @app.errorhandler(HTTPException)
    def explain(error):
        return {"message": error.description}, error.code

    @app.get("/session")
    def settings():
        return {
            "badge": observer.badge,
            "name": observer.name,
            "region": observer.region,
            "role": observer.role,
            "day": session.calendar.isoformat(),
        }

    for module in (catalog, dispatch, journals, planning, schedule, surveys):
        app.register_blueprint(module.routes)

    return app.test_client()
