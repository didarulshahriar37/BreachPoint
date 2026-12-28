import os
from pathlib import Path

from dotenv import load_dotenv
from sqlmodel import SQLModel, Session, create_engine


# Locate BreachPoint root directory
ROOT_DIR = Path(__file__).resolve().parents[3]

load_dotenv(ROOT_DIR / ".env")

DATABASE_URL = os.getenv("DATABASE_URL")

if not DATABASE_URL:
    raise ValueError("DATABASE_URL not found in .env")


engine = create_engine(
    DATABASE_URL,
    echo=True,
    pool_pre_ping=True
)


def get_session():
    with Session(engine) as session:
        yield session