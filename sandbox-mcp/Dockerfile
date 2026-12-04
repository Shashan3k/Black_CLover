FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY fixture_contract.json server.py policy.json policy_default.json ./
COPY seed_data/ ./seed_data/
USER 10001:10001
EXPOSE 8001
CMD ["python", "server.py", "--host", "0.0.0.0"]
