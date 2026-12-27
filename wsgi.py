"""Entry point for gunicorn on Hugging Face Spaces."""
from coralcare_api import create_app

app = create_app()
