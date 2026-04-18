from enum import Enum
from typing import List, Dict, Set, Callable, Any
from functools import wraps
from fastapi import HTTPException, Depends, status

from auth import get_current_user_jwt, fake_users_db


class Role(str, Enum):
    ADMIN = "admin"
    USER = "user"
    GUEST = "guest"


# База пользователей с ролями (расширение fake_users_db)
# Для хранения ролей пользователей
user_roles: Dict[str, Role] = {}


def add_user_role(username: str, role: Role) -> None:
    """Добавление роли пользователю"""
    user_roles[username] = role


def get_user_role(username: str) -> Role:
    """Получение роли пользователя"""
    return user_roles.get(username, Role.GUEST)


# Определение разрешений для каждой роли
class Permissions:
    # Разрешения для администратора
    ADMIN_PERMISSIONS: Set[str] = {
        "create_user", "delete_user", "update_user", "read_user",
        "create_todo", "read_todo", "update_todo", "delete_todo",
        "admin_access"
    }

    # Разрешения для пользователя
    USER_PERMISSIONS: Set[str] = {
        "read_todo", "update_todo", "create_todo"
    }

    # Разрешения для гостя
    GUEST_PERMISSIONS: Set[str] = {
        "read_todo"
    }

    @classmethod
    def get_permissions_for_role(cls, role: Role) -> Set[str]:
        """Получение разрешений для роли"""
        if role == Role.ADMIN:
            return cls.ADMIN_PERMISSIONS
        elif role == Role.USER:
            return cls.USER_PERMISSIONS
        else:
            return cls.GUEST_PERMISSIONS

    @classmethod
    def has_permission(cls, role: Role, permission: str) -> bool:
        """Проверка наличия разрешения у роли"""
        return permission in cls.get_permissions_for_role(role)


def require_role(required_role: Role):
    """Декоратор для проверки роли пользователя"""
    def decorator(func: Callable):
        @wraps(func)
        async def wrapper(*args, username: str = Depends(get_current_user_jwt), **kwargs):
            user_role = get_user_role(username)
            # Проверка: администратор может всё, остальные - только свою роль
            if user_role != required_role and user_role != Role.ADMIN:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Access denied. Required role: {required_role.value}, user role: {user_role.value}"
                )
            return await func(*args, **kwargs)
        return wrapper
    return decorator


def require_permission(permission: str):
    """Декоратор для проверки разрешения"""
    def decorator(func: Callable):
        @wraps(func)
        async def wrapper(*args, username: str = Depends(get_current_user_jwt), **kwargs):
            user_role = get_user_role(username)
            if not Permissions.has_permission(user_role, permission):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Access denied. Required permission: {permission}"
                )
            return await func(*args, **kwargs)
        return wrapper
    return decorator