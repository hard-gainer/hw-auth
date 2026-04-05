import os
from datetime import datetime, timedelta, timezone

import bcrypt
import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from password_validator import PasswordValidator
from pydantic import BaseModel, EmailStr
from sqlalchemy import select
from sqlalchemy.orm import Session

from db import engine, get_db
from models import Base, User


JWT_SECRET = os.getenv("JWT_SECRET", "secret")
JWT_ALGORITHM = "HS256"
JWT_EXPIRE_MINUTES = int(os.getenv("JWT_EXPIRE_MINUTES", "60"))

app = FastAPI()
Base.metadata.create_all(bind=engine)

password_schema = PasswordValidator()
password_schema.min(
    8
).has().uppercase().has().digits().has().no().spaces().has().symbols()


class RegisterUserRequest(BaseModel):
    email: EmailStr
    password: str


class AuthUserRequest(BaseModel):
    email: EmailStr
    password: str


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    if request.url.path == "/register":
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={"detail": "invalid request payload"},
        )

    if request.url.path == "/auth":
        return Response(status_code=status.HTTP_401_UNAUTHORIZED)

    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.errors()},
    )


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(req: RegisterUserRequest, db: Session = Depends(get_db)):
    existing_user = db.scalar(select(User).where(User.email == req.email))
    if existing_user is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="user with such email already exists",
        )

    if not password_schema.validate(req.password):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="password is too weak",
        )

    hashed_password = bcrypt.hashpw(
        req.password.encode("utf-8"), bcrypt.gensalt()
    ).decode("utf-8")
    user = User(email=req.email, password=hashed_password)
    db.add(user)
    db.commit()
    return Response(status_code=status.HTTP_201_CREATED)


@app.post("/auth", status_code=status.HTTP_200_OK)
def auth_user(req: AuthUserRequest, db: Session = Depends(get_db)):
    user = db.scalar(select(User).where(User.email == req.email))
    if user is None:
        return Response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="wrong email or password",
        )

    if not bcrypt.checkpw(req.password.encode("utf-8"), user.password.encode("utf-8")):
        return Response(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="wrong email or password",
        )

    expires_at = datetime.now(timezone.utc) + timedelta(minutes=JWT_EXPIRE_MINUTES)
    token = jwt.encode(
        {"user_id": user.id, "exp": expires_at},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    return {"token": token}
