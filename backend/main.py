"""FastAPI application entry point."""

from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.api.routes import router
from backend.config import get_settings
from backend.database.connection import initialize_database
from backend.utils.logging import configure_logging, get_logger

configure_logging()
logger = get_logger(__name__)


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings = get_settings()
    initialize_database(settings.database_path)
    logger.info("database_initialized", extra={"database_path": str(settings.database_path)})
    yield


app = FastAPI(title="Autonomous Cybersecurity Operations Center", version="0.1.0", lifespan=lifespan)
app.include_router(router)
