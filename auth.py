from fastapi import HTTPException, Depends, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials, HTTPBearer, HTTPAuthorizationCredentials
from passlib.context import CryptContext
import secrets
import jwt
from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from pydantic import BaseModel

from config import settings

# Инициализация PassLib CryptContext с Bcrypt (Задание 6.2)
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

# In-memory база для заданий 6.2, 6.3, 6.4, 6.5, 7.1
fake_users_db: Dict[str, Dict[str, Any]] = {}

# HTTP Basic security
security_basic = HTTPBasic()
# HTTP Bearer security для JWT
security_bearer = HTTPBearer(auto_error=False)


# Pydantic модели (Задание 6.2)
class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


# Функции для работы с паролями
def get_password_hash(password: str) -> str:
    """Хеширование пароля"""
    return pwd_context.hash(password)


def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Проверка пароля"""
    return pwd_context.verify(plain_password, hashed_password)


# Функция аутентификации (Задание 6.2)
async def auth_user(credentials: HTTPBasicCredentials = Depends(security_basic)) -> UserInDB:
    """
    Зависимость аутентификации пользователя.
    Извлекает username и password из заголовка Authorization.
    """
    username = credentials.username
    password = credentials.password

    # Поиск пользователя в in-memory базе
    user_data = fake_users_db.get(username)

    if user_data is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    # Сравнение логин-строк с защитой от тайминг-атак
    if not secrets.compare_digest(username, user_data["username"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    # Проверка пароля
    if not verify_password(password, user_data["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return UserInDB(username=username, hashed_password=user_data["hashed_password"])


# JWT функции (Задание 6.4 и 6.5)
def create_jwt_token(username: str, expires_delta: Optional[timedelta] = None) -> str:
    """Создание JWT токена"""
    if expires_delta is None:
        expires_delta = timedelta(minutes=settings.JWT_EXPIRATION_MINUTES)

    payload = {
        "sub": username,
        "exp": datetime.utcnow() + expires_delta,
        "iat": datetime.utcnow(),
    }
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


def decode_jwt_token(token: str) -> Optional[str]:
    """Декодирование и проверка JWT токена"""
    try:
        payload = jwt.decode(
            token, settings.JWT_SECRET_KEY, algorithms=[settings.JWT_ALGORITHM]
        )
        return payload.get("sub")
    except jwt.PyJWTError:
        return None


async def get_current_user_jwt(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security_bearer),
) -> str:
    """Зависимость для получения текущего пользователя из JWT токена"""
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Not authenticated",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    username = decode_jwt_token(token)

    if username is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Проверка существования пользователя
    if username not in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User not found",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return username


# Заглушка для authenticate_user (Задание 6.4)
def authenticate_user_stub(username: str, password: str) -> bool:
    """Заглушка для проверки пользователя"""
    user = fake_users_db.get(username)
    if user is None:
        return False
    return verify_password(password, user["hashed_password"])