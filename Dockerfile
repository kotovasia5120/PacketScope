ARG PYTHON_IMAGE=python:3.11-slim-bookworm
FROM ${PYTHON_IMAGE}

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

COPY Makefile pyproject.toml README.md requirements.lock ./
COPY packetscope ./packetscope
COPY tests ./tests

RUN python -m packetscope.build_backend --check \
    && python -m compileall -q packetscope tests \
    && python -m unittest discover -s tests -p 'test_*.py' -v

EXPOSE 8765
CMD ["python", "-m", "packetscope.cli", "serve", "--host", "0.0.0.0", "--port", "8765"]
