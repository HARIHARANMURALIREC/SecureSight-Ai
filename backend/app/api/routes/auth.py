from fastapi import APIRouter

from app.api.deps import CurrentUser, DbDep
from app.core.security import create_access_token
from app.models import User
from app.schemas.auth import LoginRequest, RegisterRequest, TokenResponse, UserOut, UserSettingsUpdate
from app.services.auth_service import authenticate, register_user

router = APIRouter(prefix="/api/auth", tags=["auth"])


@router.post("/register", response_model=TokenResponse, status_code=201)
def register(payload: RegisterRequest, db: DbDep) -> TokenResponse:
    user = register_user(db, payload)
    return TokenResponse(access_token=create_access_token(user.id, extra={"email": user.email}))


@router.post("/login", response_model=TokenResponse)
def login(payload: LoginRequest, db: DbDep) -> TokenResponse:
    _, token = authenticate(db, payload)
    return TokenResponse(access_token=token)


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> UserOut:
    return user


@router.post("/logout", status_code=204)
def logout() -> None:
    return None


@router.patch("/me/settings", response_model=UserOut)
def update_settings(payload: UserSettingsUpdate, db: DbDep, user: CurrentUser) -> User:
    data = payload.model_dump(exclude_unset=True)
    for key, value in data.items():
        setattr(user, key, value)
    db.add(user)
    db.commit()
    db.refresh(user)
    return user
