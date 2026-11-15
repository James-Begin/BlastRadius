import os

from fastapi import APIRouter
from generated.shop_pb2 import OrderRequest
from sqlmodel import select

from .models import User

router = APIRouter(prefix="/v1")


@router.get("/users")
def users(session):
    enabled = os.getenv("FEATURE_ENABLED")
    request = OrderRequest()
    return session.exec(select(User)), enabled, request
