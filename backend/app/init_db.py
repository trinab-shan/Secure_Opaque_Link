from backend.app.db import engine, Base
from backend.app import models   # <-- VERY IMPORTANT

async def init():
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.drop_all)   # optional but good for dev
        await conn.run_sync(Base.metadata.create_all)

    print("✅ Database initialized (tables created).")

if __name__ == "__main__":
    import asyncio
    asyncio.run(init())
