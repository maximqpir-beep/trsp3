from fastapi import FastAPI, Depends, HTTPException, status, Request
from fastapi.security import HTTPBasicCredentials, HTTPBasic, HTTPAuthorizationCredentials
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from typing import Optional, Dict, List
import secrets
from datetime import timedelta

from config import settings
from auth import (
    auth_user, UserInDB, User, UserBase,
    get_password_hash, verify_password, fake_users_db,
    create_jwt_token, decode_jwt_token, get_current_user_jwt,
    authenticate_user_stub, security_basic, security_bearer
)
from database import get_db_connection, init_all_tables
from rbac import (
    Role, add_user_role, get_user_role, require_role, require_permission,
    user_roles, Permissions
)
from rate_limiter import check_rate_limit

# Инициализация таблиц БД
init_all_tables()

# Создание приложения FastAPI
app = FastAPI(title="FastAPI Server Application")


# ==================== Pydantic модели для Todo (Задание 8.2) ====================

class TodoCreate(BaseModel):
    title: str
    description: str


class TodoUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    completed: Optional[bool] = None


class TodoResponse(BaseModel):
    id: int
    title: str
    description: str
    completed: bool


# ==================== Задание 6.1 - Простая аутентификация ====================

# In-memory база для задания 6.1
simple_users_db = {
    "admin": "secret123"
}


@app.get("/login_simple")
async def login_simple(credentials: HTTPBasicCredentials = Depends(security_basic)):
    """Простая аутентификация (Задание 6.1)"""
    username = credentials.username
    password = credentials.password

    if username not in simple_users_db or simple_users_db[username] != password:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
            headers={"WWW-Authenticate": "Basic"},
        )

    return {"message": "You got my secret, welcome"}


# ==================== Задание 6.2 - Безопасная аутентификация ====================

@app.post("/register", status_code=status.HTTP_201_CREATED)
async def register(user: User, request: Request):
    """Регистрация нового пользователя (Задание 6.2 и 6.5)"""
    # Rate limiting: 1 запрос в минуту
    await check_rate_limit(request, "register", limit=1, window_seconds=60)

    # Проверка существования пользователя
    if user.username in fake_users_db:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists"
        )

    # Создание пользователя с хешем пароля
    hashed_password = get_password_hash(user.password)
    fake_users_db[user.username] = {
        "username": user.username,
        "hashed_password": hashed_password
    }

    # Назначение роли по умолчанию (для задания 7.1)
    add_user_role(user.username, Role.USER)

    return {"message": "New user created"}


@app.get("/login_basic")
async def login_basic(user: UserInDB = Depends(auth_user)):
    """Логин с базовой аутентификацией (Задание 6.2)"""
    return {"message": f"Welcome, {user.username}!"}


# ==================== Задание 6.3 - Управление документацией ====================

def protect_docs():
    """Защита документации в DEV режиме"""
    def dependency(credentials: HTTPBasicCredentials = Depends(security_basic)):
        correct_username = settings.DOCS_USER
        correct_password = settings.DOCS_PASSWORD

        if not secrets.compare_digest(credentials.username, correct_username) or \
           not secrets.compare_digest(credentials.password, correct_password):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid credentials",
                headers={"WWW-Authenticate": "Basic"},
            )
        return True
    return dependency


# Переопределение эндпоинтов документации в зависимости от режима
if settings.MODE == "PROD":
    # В PROD режиме документация отключена
    @app.get("/docs", include_in_schema=False)
    @app.get("/openapi.json", include_in_schema=False)
    @app.get("/redoc", include_in_schema=False)
    async def disabled_docs():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")

elif settings.MODE == "DEV":
    # В DEV режиме защищаем /docs, скрываем /redoc
    docs_auth = protect_docs()

    @app.get("/docs", include_in_schema=False, dependencies=[Depends(docs_auth)])
    async def protected_docs():
        from fastapi.openapi.docs import get_swagger_ui_html
        return get_swagger_ui_html(openapi_url="/openapi.json", title="API Docs")

    @app.get("/openapi.json", include_in_schema=False, dependencies=[Depends(docs_auth)])
    async def protected_openapi():
        from fastapi.openapi.docs import get_swagger_ui_html
        return JSONResponse(content=app.openapi())

    @app.get("/redoc", include_in_schema=False)
    async def hidden_redoc():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not Found")
else:
    # Недопустимое значение MODE
    raise ValueError(f"Invalid MODE value: {settings.MODE}. Must be DEV or PROD")


# ==================== Задание 6.4 - JWT аутентификация ====================

class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


@app.post("/login_jwt", response_model=TokenResponse)
async def login_jwt(login_data: LoginRequest, request: Request):
    """JWT логин (Задание 6.4)"""
    # Rate limiting: 5 запросов в минуту
    await check_rate_limit(request, "login", limit=5, window_seconds=60)

    # Поиск пользователя
    user = fake_users_db.get(login_data.username)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # Проверка пароля
    if not verify_password(login_data.password, user["hashed_password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authorization failed"
        )

    # Создание JWT токена
    access_token = create_jwt_token(login_data.username)
    return TokenResponse(access_token=access_token)


@app.get("/protected_resource")
async def protected_resource(username: str = Depends(get_current_user_jwt)):
    """Защищенный ресурс (Задание 6.4 и 6.5)"""
    return {"message": "Access granted"}


# ==================== Задание 6.5 - Расширенная JWT + Rate Limiter ====================

# Rate limiter уже реализован в эндпоинтах /register и /login_jwt


# ==================== Задание 7.1 - RBAC (Role-Based Access Control) ====================

# Эндпоинт для назначения роли (только для администратора)
class RoleAssignment(BaseModel):
    username: str
    role: Role


@app.post("/admin/assign_role", dependencies=[Depends(require_role(Role.ADMIN))])
async def assign_role(assignment: RoleAssignment, admin: str = Depends(get_current_user_jwt)):
    """Назначение роли пользователю (только для администратора)"""
    if assignment.username not in fake_users_db:
        raise HTTPException(status_code=404, detail="User not found")
    add_user_role(assignment.username, assignment.role)
    return {"message": f"Role {assignment.role.value} assigned to {assignment.username}"}


# Эндпоинты с разными уровнями доступа
@app.get("/admin/users")
@require_role(Role.ADMIN)
async def get_all_users(username: str = Depends(get_current_user_jwt)):
    """Только для администратора"""
    users_list = [{"username": u, "role": get_user_role(u).value} for u in fake_users_db.keys()]
    return {"users": users_list}


@app.get("/user/profile")
@require_role(Role.USER)
async def get_user_profile(username: str = Depends(get_current_user_jwt)):
    """Для пользователей и администратора"""
    return {"username": username, "role": get_user_role(username).value}


@app.get("/guest/info")
@require_role(Role.GUEST)
async def get_guest_info(username: str = Depends(get_current_user_jwt)):
    """Для гостей"""
    return {"message": "Guest access granted", "username": username}


# Эндпоинты с проверкой разрешений
@app.post("/todos")
@require_permission("create_todo")
async def create_todo(todo: TodoCreate, username: str = Depends(get_current_user_jwt)):
    """Создание Todo (требует разрешения create_todo)"""
    with get_db_connection() as conn:
        cursor = conn.execute(
            "INSERT INTO todos (title, description, completed) VALUES (?, ?, 0)",
            (todo.title, todo.description)
        )
        todo_id = cursor.lastrowid

    return TodoResponse(id=todo_id, title=todo.title, description=todo.description, completed=False)


@app.get("/todos/{todo_id}")
@require_permission("read_todo")
async def get_todo(todo_id: int, username: str = Depends(get_current_user_jwt)):
    """Получение Todo по ID (требует разрешения read_todo)"""
    with get_db_connection() as conn:
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()

    if row is None:
        raise HTTPException(status_code=404, detail="Todo not found")

    return TodoResponse(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))


@app.get("/todos")
@require_permission("read_todo")
async def get_all_todos(username: str = Depends(get_current_user_jwt)):
    """Получение всех Todo"""
    with get_db_connection() as conn:
        rows = conn.execute("SELECT * FROM todos").fetchall()

    return [TodoResponse(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"])) for row in rows]


@app.put("/todos/{todo_id}")
@require_permission("update_todo")
async def update_todo(todo_id: int, todo_update: TodoUpdate, username: str = Depends(get_current_user_jwt)):
    """Обновление Todo"""
    with get_db_connection() as conn:
        # Проверка существования
        existing = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="Todo not found")

        # Формирование запроса на обновление
        updates = []
        params = []
        if todo_update.title is not None:
            updates.append("title = ?")
            params.append(todo_update.title)
        if todo_update.description is not None:
            updates.append("description = ?")
            params.append(todo_update.description)
        if todo_update.completed is not None:
            updates.append("completed = ?")
            params.append(1 if todo_update.completed else 0)

        if updates:
            params.append(todo_id)
            conn.execute(f"UPDATE todos SET {', '.join(updates)} WHERE id = ?", params)

        # Получение обновленной записи
        row = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()

    return TodoResponse(id=row["id"], title=row["title"], description=row["description"], completed=bool(row["completed"]))


@app.delete("/todos/{todo_id}")
@require_permission("delete_todo")
async def delete_todo(todo_id: int, username: str = Depends(get_current_user_jwt)):
    """Удаление Todo"""
    with get_db_connection() as conn:
        existing = conn.execute("SELECT * FROM todos WHERE id = ?", (todo_id,)).fetchone()
        if existing is None:
            raise HTTPException(status_code=404, detail="Todo not found")

        conn.execute("DELETE FROM todos WHERE id = ?", (todo_id,))

    return {"message": "Todo deleted successfully"}


# ==================== Задание 8.1 - SQLite регистрация ====================

class UserRegister(BaseModel):
    username: str
    password: str


@app.post("/register_sqlite", status_code=status.HTTP_201_CREATED)
async def register_sqlite(user: UserRegister):
    """Регистрация с сохранением в SQLite (Задание 8.1)"""
    try:
        with get_db_connection() as conn:
            conn.execute(
                "INSERT INTO users (username, password) VALUES (?, ?)",
                (user.username, user.password)
            )
        return {"message": "User registered successfully!"}
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username already exists")


# ==================== Задание 8.2 - CRUD операции ====================

# CRUD эндпоинты для Todo уже реализованы выше:
# POST /todos - создание
# GET /todos/{todo_id} - получение одного
# GET /todos - получение всех
# PUT /todos/{todo_id} - обновление
# DELETE /todos/{todo_id} - удаление


# ==================== Запуск приложения ====================

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)