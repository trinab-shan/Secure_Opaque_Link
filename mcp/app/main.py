from fastapi import FastAPI

app = FastAPI()

@app.get("/mcp/health")
async def mcp_health():
    return {"mcp": "ok"}
