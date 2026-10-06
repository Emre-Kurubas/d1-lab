FROM python:3.13-slim
RUN useradd --create-home app
WORKDIR /app
COPY services/mcp-server/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/mcp-server/mcp_server ./mcp_server
COPY contracts /contracts
USER app
ENV PYTHONUNBUFFERED=1 HOST=0.0.0.0
# Probe the address the server actually listens on (compose narrows HOST to mcp-net).
HEALTHCHECK --interval=5s --timeout=2s --retries=10 \
  CMD python -c "import os, urllib.request; h = os.environ['HOST'].replace('0.0.0.0', '127.0.0.1'); urllib.request.urlopen('http://' + h + ':8000/health', timeout=1)"
CMD ["python", "-m", "mcp_server"]
