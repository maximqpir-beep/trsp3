from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from fastapi import FastAPI, Request, HTTPException
import time
from collections import defaultdict
from datetime import datetime, timedelta


# Простая реализация rate limiter (без сторонних библиотек)
class SimpleRateLimiter:
    """Простая реализация ограничения запросов"""

    def __init__(self):
        self.requests: dict = defaultdict(list)

    def is_allowed(self, key: str, limit: int, window_seconds: int) -> bool:
        """
        Проверка, разрешен ли запрос
        key: идентификатор (например, IP + endpoint)
        limit: максимальное количество запросов
        window_seconds: временное окно в секундах
        """
        now = time.time()
        # Очистка старых запросов
        self.requests[key] = [t for t in self.requests[key] if now - t < window_seconds]

        if len(self.requests[key]) >= limit:
            return False

        self.requests[key].append(now)
        return True


rate_limiter = SimpleRateLimiter()


def get_rate_limit_key(request: Request, endpoint: str) -> str:
    """Получение ключа для rate limiting"""
    client_ip = request.client.host if request.client else "unknown"
    return f"{client_ip}:{endpoint}"


async def check_rate_limit(request: Request, endpoint: str, limit: int, window_seconds: int):
    """Проверка rate limit"""
    key = get_rate_limit_key(request, endpoint)
    if not rate_limiter.is_allowed(key, limit, window_seconds):
        raise HTTPException(
            status_code=429,
            detail="Too many requests"
        )