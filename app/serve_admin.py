"""Uvicorn entrypoint for the local-network admin app."""

from app.admin import create_app

app = create_app()
