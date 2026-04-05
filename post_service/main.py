import os

import jwt
from fastapi import Depends, FastAPI, Header, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from db import engine, get_db
from models import Base, Message


JWT_SECRET = os.getenv("JWT_SECRET", "change-me-in-production")
JWT_ALGORITHM = "HS256"

app = FastAPI()
Base.metadata.create_all(bind=engine)


class PublishMessageRequest(BaseModel):
    message: str


@app.post("/messages", status_code=status.HTTP_201_CREATED)
def publish_message(
    req: PublishMessageRequest,
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
):
    if authorization is None or not authorization.startswith("Bearer "):
        return Response(status_code=status.HTTP_400_BAD_REQUEST)

    token = authorization.removeprefix("Bearer ").strip()

    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.ExpiredSignatureError:
        return Response(status_code=status.HTTP_401_UNAUTHORIZED)
    except jwt.InvalidSignatureError:
        return Response(status_code=status.HTTP_400_BAD_REQUEST)
    except jwt.InvalidTokenError:
        return Response(status_code=status.HTTP_400_BAD_REQUEST)

    user_id = payload.get("user_id")
    if not isinstance(user_id, int):
        return Response(status_code=status.HTTP_400_BAD_REQUEST)

    db.add(Message(user_id=user_id, message=req.message))
    db.commit()
    return Response(status_code=status.HTTP_201_CREATED)
