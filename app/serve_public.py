"""Uvicorn entrypoint for the public read-only app."""

from app.public import create_app

app = create_app()
