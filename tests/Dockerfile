FROM python:3.13-slim
WORKDIR /repo
COPY requirements-dev.txt .
RUN pip install --no-cache-dir -r requirements-dev.txt
COPY contracts ./contracts
COPY fixtures ./fixtures
COPY tests ./tests
ENV CONTRACTS_DIR=/repo/contracts
CMD ["pytest", "-v", "tests/e2e/in_network"]
