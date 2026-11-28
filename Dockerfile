FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1
ENV PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

COPY requirements.txt .
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY crypto ./crypto
COPY server ./server
COPY client ./client
COPY config ./config

EXPOSE 8000 8001
