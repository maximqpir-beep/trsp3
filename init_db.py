#!/usr/bin/env python
"""Скрипт для инициализации базы данных"""

from database import init_all_tables

if __name__ == "__main__":
    init_all_tables()
    print("База данных успешно инициализирована")