FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    MCP_TRANSPORT=stdio

WORKDIR /app
COPY backend/pyproject.toml ./backend/
COPY backend/app/ ./backend/app/
RUN python -m pip install --no-cache-dir ./backend

COPY sandbox-mcp/fixture_contract.json sandbox-mcp/server.py sandbox-mcp/policy.json sandbox-mcp/policy_default.json ./sandbox-mcp/
COPY sandbox-mcp/policy.json /var/lib/corphelp/policy.json
COPY sandbox-mcp/seed_data/ ./sandbox-mcp/seed_data/

EXPOSE 8000
CMD ["python", "-m", "uvicorn", "app.main:app", "--app-dir", "backend", "--host", "0.0.0.0", "--port", "8000"]
