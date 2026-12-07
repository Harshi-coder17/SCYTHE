from typing import Optional
from fastapi import Depends, HTTPException, status, Form
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from database.database import get_db
from database.models import User
from auth.jwt import JWTError, decode_access_token

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/auth/login")


class OAuth2PasswordRequestForm:
    """
    Dependency class to collect username and password as form data for OAuth2 password flow.
    Pydantic 2.x compatible definition avoiding FieldInfo metadata incompatibilities.
    """
    def __init__(
        self,
        grant_type: Optional[str] = Form(default=None),
        username: str = Form(),
        password: str = Form(),
        scope: str = Form(default=""),
        client_id: Optional[str] = Form(default=None),
        client_secret: Optional[str] = Form(default=None),
    ):
        self.grant_type = grant_type
        self.username = username
        self.password = password
        self.scopes = scope.split()
        self.client_id = client_id
        self.client_secret = client_secret


credentials_exception = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


def is_token_version_valid(user: User, payload: dict) -> bool:
    """Reject tokens issued before the user's current token_version."""
    user_tv = getattr(user, "token_version", None)
    if not isinstance(user_tv, int) or isinstance(user_tv, bool):
        return True
    token_tv = payload.get("tv")
    if token_tv is None:
        return user_tv == 0
    return token_tv == user_tv


def get_current_user(
    token: str = Depends(oauth2_scheme),
    db: Session = Depends(get_db),
) -> User:

    try:
        payload = decode_access_token(token, db=db)
    except JWTError:
        raise credentials_exception

    user_id: str = payload.get("sub")
    if user_id is None:
        raise credentials_exception

    user = db.query(User).filter(User.id == user_id).first()
    if user is None:
        raise credentials_exception

    if not is_token_version_valid(user, payload):
        raise credentials_exception

    if hasattr(user, "is_active") and not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account deactivated")

    return user


def get_current_active_user(
    current_user: User = Depends(get_current_user),
) -> User:
    if hasattr(current_user, "is_active") and not current_user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account deactivated")
    return current_user
