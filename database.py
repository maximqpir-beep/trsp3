import sqlite3
from contextlib import contextmanager


DATABASE_NAME = "todos.db"


@contextmanager
def get_db_connection():
    """Context manager для работы с базой данных"""
    conn = sqlite3.connect(DATABASE_NAME)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_users_table():
    """Создание таблицы users (Задание 8.1)"""
    with get_db_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE,
                password TEXT NOT NULL
            )
        """)
        print("Таблица users создана успешно")


def init_todos_table():
    """Создание таблицы todos (Задание 8.2)"""
    with get_db_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS todos (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT,
                completed BOOLEAN DEFAULT 0
            )
        """)
        print("Таблица todos создана успешно")


def init_all_tables():
    """Инициализация всех таблиц"""
    init_users_table()
    init_todos_table()


if __name__ == "__main__":
    init_all_tables()