"""Indexing fixture, not a runnable app.

The FastAPI import exists so route extraction has something to find."""

import os

from fastapi import FastAPI

from .pricing import total

app = FastAPI()


@app.post("/checkout")
def checkout(quantity: int = 1) -> dict:
    enabled = os.getenv("CHECKOUT_ENABLED", "false") == "true"
    return {"enabled": enabled, "total": total(quantity)}
