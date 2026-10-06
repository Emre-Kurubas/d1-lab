FROM python:3.13-slim
RUN useradd --create-home app
WORKDIR /app
COPY services/mcp-server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/mcp-server/mcp_server ./mcp_server
COPY contracts /contracts
USER app
ENV PYTHONUNBUFFERED=1
HEALTHCHECK --interval=5s --timeout=2s --retries=10 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=1)"
CMD ["python", "-m", "mcp_server"]
