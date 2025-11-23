from sqlalchemy import Column, String, LargeBinary, Boolean, Integer, DateTime, JSON
from sqlalchemy.sql import func
from .db import Base

class Link(Base):
    __tablename__ = "links"

    token = Column(String(64), primary_key=True, index=True)
    ciphertext = Column(LargeBinary, nullable=False)
    dek_wrapped = Column(LargeBinary, nullable=False)
    kid = Column(String(128), nullable=False)

    proxy = Column(Boolean, default=True)
    active = Column(Boolean, default=True)

    created_at = Column(DateTime(timezone=True), server_default=func.now())
    expires_at = Column(DateTime(timezone=True))

    access_count = Column(Integer, default=0)
    last_accessed = Column(DateTime(timezone=True))

    extra_metadata = Column(JSON)   # FIXED, was `metadata`
