"""
Database Configuration and Session Management
"""

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from sqlalchemy.ext.declarative import declarative_base
import os
from dotenv import load_dotenv

from .models import Base, User, OAuthClient
from .security import get_password_hash

load_dotenv()

# Database URL
DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./oauth_provider.db")

# Create engine
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})

# Create session factory
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def get_db():
    """Get database session"""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def create_tables():
    """Create all database tables"""
    Base.metadata.create_all(bind=engine)

    # Create default OAuth client and test user
    db = SessionLocal()
    try:
        # Create default OAuth client if it doesn't exist
        existing_client = (
            db.query(OAuthClient)
            .filter(
                OAuthClient.client_id
                == os.getenv("DEFAULT_CLIENT_ID", "test_client_id")
            )
            .first()
        )

        if not existing_client:
            default_client = OAuthClient(
                client_id=os.getenv("DEFAULT_CLIENT_ID", "test_client_id"),
                client_secret=os.getenv("DEFAULT_CLIENT_SECRET", "test_client_secret"),
                client_name="Test OAuth Client",
                redirect_uris=os.getenv(
                    "DEFAULT_REDIRECT_URI", "http://localhost:3000/auth/callback"
                ),
                scopes="openid profile email",
            )
            db.add(default_client)

        # Create test user if it doesn't exist
        existing_user = db.query(User).filter(User.username == "testuser").first()
        if not existing_user:
            test_user = User(
                username="testuser",
                email="test@example.com",
                hashed_password=get_password_hash("testpassword"),
                first_name="Test",
                last_name="User",
            )
            db.add(test_user)

        db.commit()
    except Exception as e:
        print(f"Error creating default data: {e}")
        db.rollback()
    finally:
        db.close()
