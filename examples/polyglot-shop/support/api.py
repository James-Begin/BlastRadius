import os

from fastapi import FastAPI

app = FastAPI()


@app.get("/api/v1/users")
def users(db):
    enabled = os.getenv("FEATURE_ENABLED")
    return db.execute("SELECT * FROM users"), enabled
