###############################################################################
# AgentWall — GCP Production Deployment
# Deploys AgentWall on Cloud Run with:
#   - Cloud Run (serverless, auto-scaling)
#   - Memorystore Redis (distributed event bus)
#   - Cloud Storage (audit log persistence)
#   - Secret Manager (API keys)
#   - Cloud Monitoring + Logging
#   - VPC Connector (private networking)
###############################################################################

terraform {
  required_version = ">= 1.5.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 5.0"
    }
  }
}

provider "google" {
  project = var.project_id
  region  = var.region
}

###############################################################################
# Variables
###############################################################################

variable "project_id" {
  description = "GCP project ID"
  type        = string
}

variable "region" {
  description = "GCP region"
  type        = string
  default     = "us-central1"
}

variable "environment" {
  description = "Deployment environment"
  type        = string
  default     = "production"
}

variable "container_image" {
  description = "Docker image URI (GCR or Artifact Registry)"
  type        = string
  default     = "gcr.io/PROJECT_ID/agentwall:latest"
}

variable "dashboard_auth_token" {
  description = "Dashboard auth token"
  type        = string
  default     = ""
  sensitive   = true
}

###############################################################################
# APIs
###############################################################################

resource "google_project_service" "apis" {
  for_each = toset([
    "run.googleapis.com",
    "redis.googleapis.com",
    "storage.googleapis.com",
    "secretmanager.googleapis.com",
    "vpcaccess.googleapis.com",
    "monitoring.googleapis.com",
    "logging.googleapis.com",
  ])
  service            = each.value
  disable_on_destroy = false
}

###############################################################################
# VPC & Networking
###############################################################################

resource "google_compute_network" "main" {
  name                    = "agentwall-vpc"
  auto_create_subnetworks = false
  depends_on              = [google_project_service.apis]
}

resource "google_compute_subnetwork" "main" {
  name          = "agentwall-subnet"
  ip_cidr_range = "10.0.0.0/24"
  region        = var.region
  network       = google_compute_network.main.id
}

resource "google_vpc_access_connector" "main" {
  name          = "agentwall-connector"
  region        = var.region
  ip_cidr_range = "10.8.0.0/28"
  network       = google_compute_network.main.name
  depends_on    = [google_project_service.apis]
}

###############################################################################
# Memorystore Redis
###############################################################################

resource "google_redis_instance" "main" {
  name           = "agentwall-redis"
  tier           = "STANDARD_HA"
  memory_size_gb = 1
  region         = var.region

  authorized_network = google_compute_network.main.id
  connect_mode       = "PRIVATE_SERVICE_ACCESS"

  redis_version     = "REDIS_7_0"
  display_name      = "AgentWall Distributed Event Bus"
  transit_encryption_mode = "SERVER_AUTHENTICATION"

  depends_on = [google_project_service.apis]
}

###############################################################################
# Cloud Storage — Audit Logs
###############################################################################

resource "google_storage_bucket" "audit_logs" {
  name          = "agentwall-audit-logs-${var.project_id}"
  location      = var.region
  force_destroy = false

  uniform_bucket_level_access = true

  versioning {
    enabled = true
  }

  lifecycle_rule {
    condition { age = 90 }
    action {
      type          = "SetStorageClass"
      storage_class = "NEARLINE"
    }
  }

  lifecycle_rule {
    condition { age = 365 }
    action {
      type          = "SetStorageClass"
      storage_class = "COLDLINE"
    }
  }

  labels = {
    environment = var.environment
    purpose     = "audit-logs"
  }
}

###############################################################################
# Secret Manager
###############################################################################

resource "google_secret_manager_secret" "dashboard_token" {
  secret_id = "agentwall-dashboard-token"
  replication {
    auto {}
  }
  depends_on = [google_project_service.apis]
}

resource "google_secret_manager_secret_version" "dashboard_token" {
  secret      = google_secret_manager_secret.dashboard_token.id
  secret_data = var.dashboard_auth_token != "" ? var.dashboard_auth_token : "change-me-in-production"
}

###############################################################################
# Service Account
###############################################################################

resource "google_service_account" "agentwall" {
  account_id   = "agentwall-sa"
  display_name = "AgentWall Service Account"
}

resource "google_storage_bucket_iam_member" "audit_logs" {
  bucket = google_storage_bucket.audit_logs.name
  role   = "roles/storage.objectAdmin"
  member = "serviceAccount:${google_service_account.agentwall.email}"
}

resource "google_secret_manager_secret_iam_member" "dashboard_token" {
  secret_id = google_secret_manager_secret.dashboard_token.id
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.agentwall.email}"
}

###############################################################################
# Cloud Run
###############################################################################

resource "google_cloud_run_v2_service" "agentwall" {
  name     = "agentwall"
  location = var.region

  template {
    service_account = google_service_account.agentwall.email

    scaling {
      min_instance_count = 1
      max_instance_count = 10
    }

    vpc_access {
      connector = google_vpc_access_connector.main.id
      egress    = "PRIVATE_RANGES_ONLY"
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8765
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }

      env {
        name  = "AGENTWALL_ENV"
        value = var.environment
      }

      env {
        name  = "REDIS_URL"
        value = "redis://${google_redis_instance.main.host}:${google_redis_instance.main.port}"
      }

      env {
        name  = "AGENTWALL_AUDIT_LOG"
        value = "/var/log/agentwall/audit.jsonl"
      }

      env {
        name = "AGENTWALL_DASHBOARD_TOKEN"
        value_source {
          secret_key_ref {
            secret  = google_secret_manager_secret.dashboard_token.secret_id
            version = "latest"
          }
        }
      }

      liveness_probe {
        http_get {
          path = "/api/health"
          port = 8765
        }
        initial_delay_seconds = 15
        period_seconds        = 30
      }

      startup_probe {
        http_get {
          path = "/api/health"
          port = 8765
        }
        initial_delay_seconds = 5
        period_seconds        = 5
        failure_threshold     = 10
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_vpc_access_connector.main,
  ]
}

# Allow public access to Cloud Run (remove for internal-only)
resource "google_cloud_run_v2_service_iam_member" "public" {
  project  = var.project_id
  location = var.region
  name     = google_cloud_run_v2_service.agentwall.name
  role     = "roles/run.invoker"
  member   = "allUsers"
}

###############################################################################
# Outputs
###############################################################################

output "cloud_run_url" {
  description = "AgentWall Cloud Run URL"
  value       = google_cloud_run_v2_service.agentwall.uri
}

output "redis_host" {
  description = "Redis host"
  value       = google_redis_instance.main.host
  sensitive   = true
}

output "audit_logs_bucket" {
  description = "GCS bucket for audit logs"
  value       = google_storage_bucket.audit_logs.name
}
