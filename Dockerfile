# ==============================================================================
#  SUPERBAN OS v6.0 SOVEREIGN APEX // DOCKERFILE
# ==============================================================================
FROM python:3.11-slim-bookworm

# Prevent Python from writing .pyc files, enable unbuffered output,
# and tune glibc malloc to stop 64MB arena fragmentation on 512MB Render free tier.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONMALLOC=malloc \
    MALLOC_ARENA_MAX=2 \
    MALLOC_MMAP_THRESHOLD_=131072 \
    MALLOC_TRIM_THRESHOLD_=131072 \
    PIP_NO_CACHE_DIR=1 \
    HEADLESS=1 \
    DOCKER=1 \
    DEBIAN_FRONTEND=noninteractive

# Install system dependencies (FFmpeg for voice DVR, opus for VoIP, build-essential)
RUN apt-get update --fix-missing && apt-get install -y --no-install-recommends \
    ffmpeg \
    libopus-dev \
    build-essential \
    curl \
    git \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Install Python requirements
COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY . .

# Ensure storage directories exist
RUN mkdir -p sessions /tmp

# Expose Web Mission Control port
EXPOSE 8000

# Container liveness healthcheck
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD curl -fsS http://127.0.0.1:${PORT:-8000}/health || exit 1

# Run Web Mission Control
CMD ["python3", "web_app.py"]
