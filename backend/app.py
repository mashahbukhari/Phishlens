"""
PhishLens - Flask Backend Application Entrypoint
Serves REST API endpoints for the PhishLens browser security extension.
Stateless, privacy-preserving architecture with no database or scan storage.
"""

import logging
import sys
from flask import Flask, jsonify
from flask_cors import CORS
from backend.config import Config
from backend.routes.scan import scan_bp


def create_app(config_class=Config) -> Flask:
    """Application factory for PhishLens backend."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Configure CORS to allow browser extension communication
    CORS(app, resources={
        r"/api/*": {
            "origins": "*",
            "methods": ["GET", "POST", "OPTIONS"],
            "allow_headers": ["Content-Type", "Authorization"]
        }
    })

    # Configure logging
    logging.basicConfig(
        level=logging.INFO,
        format="[%(asctime)s] [%(levelname)s] PhishLens: %(message)s",
        handlers=[logging.StreamHandler(sys.stdout)]
    )

    # Register blueprints
    app.register_blueprint(scan_bp)

    @app.route("/", methods=["GET"])
    def root():
        return jsonify({
            "service": "PhishLens AI Phishing Detection API",
            "status": "online",
            "endpoints": {
                "health": "/api/health",
                "scan": "/api/scan"
            },
            "documentation": "https://github.com/phishlens/phishlens"
        })

    @app.errorhandler(404)
    def not_found(e):
        return jsonify({"error": "Endpoint not found."}), 404

    @app.errorhandler(405)
    def method_not_allowed(e):
        return jsonify({"error": "HTTP method not allowed for this endpoint."}), 405

    @app.errorhandler(500)
    def internal_server_error(e):
        return jsonify({"error": "Internal server error occurred."}), 500

    return app


if __name__ == "__main__":
    app = create_app()
    print(f"\n[🚀] Starting PhishLens AI Backend at http://{Config.HOST}:{Config.PORT}")
    print("     Privacy Mode: Active (No database, zero URL persistence)")
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)
