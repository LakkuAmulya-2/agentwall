FROM python:3.11-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    build-essential \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy and install Python dependencies
COPY pyproject.toml .
RUN pip install --no-cache-dir -e ".[prod]"

# Copy application
COPY agentwall/ ./agentwall/
COPY policies/ ./policies/
COPY agentwall.yaml .

# Create necessary directories
RUN mkdir -p /var/log/agentwall /var/run/agentwall

# Non-root user
RUN useradd -m -u 1000 agentwall && chown -R agentwall:agentwall /app /var/log/agentwall /var/run/agentwall
USER agentwall

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8765/health || exit 1

# Environment
ENV AGENTWALL_ENV=production
ENV PYTHONUNBUFFERED=1
ENV PORT=8765

# Expose ports
EXPOSE 8765 9090

# Run dashboard server
CMD ["python", "-m", "agentwall.dashboard.server"]
