from sqlmodel import Session, create_engine

from app.core.config import settings

engine = create_engine(
    settings.sqlalchemy_database_url,
    echo=settings.DB_ECHO,
    pool_pre_ping=True,
)


def get_session():
    with Session(engine) as session:
        yield session
