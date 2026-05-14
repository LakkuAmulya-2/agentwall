# AgentWall Deployment Guide

## Quick Start (Development)

```bash
cd agentwall
pip install -e ".[dev]"
pytest tests/
```

---

## Production Deployment

### 1. Docker Deployment

**Dockerfile:**

```dockerfile
FROM python:3.11-slim

WORKDIR /app

# Install dependencies
COPY pyproject.toml .
RUN pip install -e ".[prod]"

# Copy source
COPY agentwall/ ./agentwall/
COPY policies/ ./policies/
COPY agentwall.yaml .

# Health check
HEALTHCHECK --interval=30s --timeout=10s CMD python -c "import agentwall; print('OK')"

# Environment
ENV AGENTWALL_ENV=production
ENV PYTHONUNBUFFERED=1
ENV PORT=8765

# Run with gunicorn (for dashboard)
CMD ["python", "-m", "agentwall.dashboard.server"]
```

**Build & Run:**

```bash
docker build -t agentwall:latest .

docker run -d \
  --name agentwall \
  -p 8765:8765 \
  -p 9090:9090 \
  -v $(pwd)/policies:/app/policies \
  -v $(pwd)/logs:/var/log/agentwall \
  -e AGENTWALL_CONFIG_FILE=/app/agentwall.yaml \
  -e AGENTWALL_AUDIT_LOG=/var/log/agentwall/audit.jsonl \
  agentwall:latest
```

### 2. Kubernetes Deployment

**deployment.yaml:**

```yaml
apiVersion: apps/v1
kind: Deployment
metadata:
  name: agentwall
  labels:
    app: agentwall
spec:
  replicas: 3
  selector:
    matchLabels:
      app: agentwall
  template:
    metadata:
      labels:
        app: agentwall
    spec:
      containers:
      - name: agentwall
        image: agentwall:latest
        ports:
        - containerPort: 8765
        - containerPort: 9090
        env:
        - name: AGENTWALL_ENV
          value: "production"
        - name: AGENTWALL_CONFIG_FILE
          value: "/etc/agentwall/config.yaml"
        volumeMounts:
        - name: config
          mountPath: /etc/agentwall
        - name: audit-logs
          mountPath: /var/log/agentwall
        livenessProbe:
          httpGet:
            path: /health
            port: 8765
          initialDelaySeconds: 30
          periodSeconds: 10
        readinessProbe:
          httpGet:
            path: /ready
            port: 8765
          initialDelaySeconds: 10
          periodSeconds: 5
        resources:
          requests:
            memory: "256Mi"
            cpu: "250m"
          limits:
            memory: "512Mi"
            cpu: "500m"
      volumes:
      - name: config
        configMap:
          name: agentwall-config
      - name: audit-logs
        persistentVolumeClaim:
          claimName: agentwall-logs
---
apiVersion: v1
kind: Service
metadata:
  name: agentwall
spec:
  type: ClusterIP
  ports:
  - port: 8765
    targetPort: 8765
    name: dashboard
  - port: 9090
    targetPort: 9090
    name: metrics
  selector:
    app: agentwall
---
apiVersion: v1
kind: PersistentVolumeClaim
metadata:
  name: agentwall-logs
spec:
  accessModes:
    - ReadWriteOnce
  resources:
    requests:
      storage: 10Gi
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: agentwall-config
data:
  agentwall.yaml: |
    security:
      enable_prompt_injection_detection: true
      enable_pii_detection: true
    reliability:
      enable_loop_detection: true
      max_iterations: 50
    observability:
      enable_tracing: true
      enable_audit_log: true
      otlp_endpoint: "http://otel-collector:4317"
```

**Deploy:**

```bash
kubectl apply -f deployment.yaml
kubectl expose deployment agentwall --type=LoadBalancer --port=8765
```

### 3. AWS Deployment (ECS)

**task-definition.json:**

```json
{
  "family": "agentwall",
  "networkMode": "awsvpc",
  "requiresCompatibilities": ["FARGATE"],
  "cpu": "256",
  "memory": "512",
  "containerDefinitions": [
    {
      "name": "agentwall",
      "image": "123456789.dkr.ecr.us-east-1.amazonaws.com/agentwall:latest",
      "portMappings": [
        {"containerPort": 8765},
        {"containerPort": 9090}
      ],
      "environment": [
        {"name": "AGENTWALL_ENV", "value": "production"},
        {"name": "AGENTWALL_AUDIT_LOG", "value": "s3://my-bucket/audit.jsonl"}
      ],
      "logConfiguration": {
        "logDriver": "awslogs",
        "options": {
          "awslogs-group": "/ecs/agentwall",
          "awslogs-region": "us-east-1",
          "awslogs-stream-prefix": "ecs"
        }
      }
    }
  ]
}
```

**Deploy:**

```bash
aws ecs register-task-definition --cli-input-json file://task-definition.json
aws ecs create-service --cluster prod --service-name agentwall --task-definition agentwall:1 --desired-count 3 --launch-type FARGATE
```

### 4. GCP Cloud Run Deployment

```bash
gcloud run deploy agentwall \
  --source . \
  --platform managed \
  --region us-central1 \
  --allow-unauthenticated \
  --set-env-vars AGENTWALL_ENV=production \
  --memory 512Mi \
  --cpu 1
```

---

## Observability Setup

### Prometheus + Grafana

**prometheus.yaml:**

```yaml
global:
  scrape_interval: 15s

scrape_configs:
  - job_name: agentwall
    static_configs:
      - targets: ['localhost:9090']
```

**Run:**

```bash
docker run -d -p 9090:9090 -v $(pwd)/prometheus.yaml:/etc/prometheus/prometheus.yaml prom/prometheus
docker run -d -p 3000:3000 grafana/grafana
```

### Jaeger Tracing

```bash
docker run -d --name jaeger \
  -p 6831:6831/udp \
  -p 16686:16686 \
  jaegertracing/all-in-one
```

**Configure in agentwall.yaml:**

```yaml
observability:
  enable_tracing: true
  otlp_endpoint: "http://localhost:4317"
```

---

## Configuration for Production

**agentwall.yaml:**

```yaml
# Security
security:
  enable_prompt_injection_detection: true
  prompt_injection_threshold: 0.75
  enable_pii_detection: true
  pii_redact: true
  enable_tool_validation: true
  blocked_tools: ["rm", "delete_user", "drop_database"]
  enable_anomaly_detection: true

# Reliability
reliability:
  enable_loop_detection: true
  max_iterations: 50
  enable_timeout: true
  step_timeout_seconds: 120
  total_timeout_seconds: 600
  enable_retry_guard: true
  max_retries: 3
  enable_budget_guard: true
  max_tokens_per_run: 100000
  max_cost_usd: 10.0

# Safety
safety:
  enable_secret_scanner: true
  secret_scanner_block: true
  enable_hallucination_detection: true
  hallucination_block_threshold: 0.85
  enable_constitutional_guard: true
  enable_explainability: true
  enable_self_learning: true
  enable_multi_agent: true

# Observability
observability:
  enable_tracing: true
  enable_audit_log: true
  audit_log_path: "/var/log/agentwall/audit.jsonl"
  enable_metrics: true
  otlp_endpoint: "http://otel-collector:4317"
  log_level: "INFO"

# Governance
governance:
  policy_file: "/etc/agentwall/policies.yaml"
  enable_rate_limiting: true
  rate_limit_rpm: 60
  enable_compliance_checks: true
  compliance_standards: ["gdpr", "hipaa"]

# Trust
trust:
  enable_zero_trust: true
  require_agent_id: true
  minimum_trust_level: "verified"
  enable_trust_scoring: true
  enable_attestation: true
```

---

## Monitoring & Alerting

### Key Metrics to Monitor

```
agentwall_runs_total              # Total runs completed
agentwall_runs_failed             # Failed runs
agentwall_threats_detected        # Security threats
agentwall_policy_violations       # Policy violations
agentwall_avg_step_duration_ms    # Performance
agentwall_tokens_per_run          # Cost tracking
agentwall_agent_trust_score       # Trust scores
```

### Alert Rules

```yaml
# Prometheus alert rules
groups:
- name: agentwall
  rules:
  - alert: HighThreatRate
    expr: rate(agentwall_threats_detected[5m]) > 0.1
    for: 5m
    
  - alert: PolicyViolations
    expr: rate(agentwall_policy_violations[5m]) > 0.5
    for: 5m
    
  - alert: SlowSteps
    expr: histogram_quantile(0.99, agentwall_step_duration_ms) > 5000
    for: 10m
```

---

## Scaling Considerations

1. **Horizontal:** Run multiple AgentWall instances, load balance
2. **Audit Log:** Store in shared filesystem or S3 for persistence
3. **Metrics:** Prometheus scraping from all instances
4. **Event Bus:** In-memory per instance (no cross-instance events)
5. **Trust Scores:** Load from shared storage if needed

---

## Security Best Practices

1. **Secrets:** Use K8s secrets or AWS Secrets Manager
2. **API Keys:** Rotate regularly, store securely
3. **Audit Logs:** Immutable, store off-system
4. **Network:** Use VPCs, security groups, firewalls
5. **TLS:** Always use HTTPS in production
6. **Authentication:** Implement auth for dashboard
7. **RBAC:** Use K8s RBAC for service account permissions

---

## Troubleshooting

### High Memory Usage

```bash
# Check context leaks
tail -f /var/log/agentwall/audit.jsonl | grep "context_close"

# Monitor GC
python -c "import gc; gc.collect()"
```

### Slow Policy Matching

```yaml
# Optimize policy file - reduce regex patterns
# Or use simpler glob patterns
policies:
  - name: "prod_agents"
    match: { environment: "production", agent_role: "standard" }
    # More specific matches are faster
```

### Audit Log Rotation

```bash
# Setup logrotate
/var/log/agentwall/audit.jsonl {
  daily
  rotate 30
  compress
  delaycompress
  notifempty
  create 0640 app app
  postrotate
    systemctl reload agentwall
  endscript
}
```

---

## Testing Deployment

```bash
# Health check
curl http://localhost:8765/health

# Metrics
curl http://localhost:9090/metrics

# Run test agent
python -c "
from agentwall.core.wall import AgentWall
import asyncio

async def test():
    wall = AgentWall()
    await wall.start()
    async with wall.guard(agent_id='test') as ctx:
        print(f'Run: {ctx.run_id}')
    await wall.stop()

asyncio.run(test())
"
```

---

## Performance Tuning

1. **Disable unused interceptors** in config
2. **Increase timeouts** if agents need more time
3. **Reduce policy matching** complexity
4. **Use async everywhere** in integrations
5. **Monitor and profile** with Jaeger/Prometheus

---

## Backup & Disaster Recovery

```bash
# Backup config
cp agentwall.yaml agentwall.yaml.backup

# Backup audit logs
aws s3 sync /var/log/agentwall s3://my-backup-bucket/agentwall/

# Restore from backup
aws s3 sync s3://my-backup-bucket/agentwall/ /var/log/agentwall
```
