import os
from dotenv import load_dotenv

load_dotenv()


class Settings:
    MODE: str = os.getenv("MODE", "DEV")
    DOCS_USER: str = os.getenv("DOCS_USER", "admin")
    DOCS_PASSWORD: str = os.getenv("DOCS_PASSWORD", "secret123")
    JWT_SECRET_KEY: str = os.getenv("JWT_SECRET_KEY", "your-secret-key-change-in-production")
    JWT_ALGORITHM: str = os.getenv("JWT_ALGORITHM", "HS256")
    JWT_EXPIRATION_MINUTES: int = int(os.getenv("JWT_EXPIRATION_MINUTES", "30"))


settings = Settings()