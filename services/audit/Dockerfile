FROM python:3.13-slim
RUN useradd --create-home app && mkdir /data && chown app /data
WORKDIR /app
COPY services/audit/requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY services/audit/audit ./audit
COPY contracts /contracts
USER app
ENV PYTHONUNBUFFERED=1
VOLUME ["/data"]
HEALTHCHECK --interval=5s --timeout=2s --retries=10 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:7100/health', timeout=1)"
CMD ["python", "-m", "audit"]
