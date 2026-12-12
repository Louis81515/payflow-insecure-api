# infra/main.tf — PayFlow GCP Infrastructure (version durcie, C5)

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
  project = "payflow-fintech-prod"
  region  = "europe-west1"
}

# 1. Bucket des journaux d'accès (traçabilité de qui lit les factures)
# nosemgrep: gcp-cloud-storage-logging, gcp-storage-versioning-enabled
resource "google_storage_bucket" "payflow_access_logs" {
  # checkov:skip=CKV_GCP_62:Bucket de destination des logs d'accès : le journaliser vers lui-même créerait une boucle infinie.
  name                        = "payflow-fintech-access-logs-prod"
  location                    = "EU"
  force_destroy               = false
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"

  versioning {
    enabled = true
  }
}

# 2. Bucket des factures marchands : privé, versionné, journalisé
# nosemgrep: gcp-storage-versioning-enabled
resource "google_storage_bucket" "payflow_invoices" {
  name                        = "payflow-fintech-invoices-prod"
  location                    = "EU"
  force_destroy               = false # Empêche un "terraform destroy" de supprimer des factures
  uniform_bucket_level_access = true  # Droits gérés uniquement par IAM (plus d'ACL objet par objet)
  public_access_prevention    = "enforced" # Bloque toute exposition publique, même par erreur

  versioning {
    enabled = true # Récupération possible après suppression ou chiffrement par un ransomware
  }

  logging {
    log_bucket = google_storage_bucket.payflow_access_logs.name
  }
}

# Lecture réservée au compte de service de l'API (moindre privilège) au lieu de "allUsers"
resource "google_storage_bucket_iam_member" "api_reads_invoices" {
  bucket = google_storage_bucket.payflow_invoices.name
  role   = "roles/storage.objectViewer"
  member = "serviceAccount:payflow-api@payflow-fintech-prod.iam.gserviceaccount.com"
}

# 3. Pare-feu : SSH uniquement via Google IAP, plus aucun port ouvert sur Internet.
# PostgreSQL (5432) n'est plus exposé : Cloud SQL n'a plus d'IP publique (accès par IP privée).
resource "google_compute_firewall" "allow_ssh_from_iap" {
  name      = "payflow-allow-ssh-from-iap"
  network   = "default"
  direction = "INGRESS"

  allow {
    protocol = "tcp"
    ports    = ["22"]
  }

  source_ranges = ["35.235.240.0/20"] # Plage officielle de Google Identity-Aware Proxy
  target_tags   = ["payflow-admin"]

  log_config {
    metadata = "INCLUDE_ALL_METADATA"
  }
}

# 4. Cloud SQL PostgreSQL : IP privée, TLS obligatoire, sauvegardes, journalisation
resource "google_sql_database_instance" "payflow_db" {
  name                = "payflow-postgres-prod"
  database_version    = "POSTGRES_18"
  region              = "europe-west1"
  deletion_protection = true

  settings {
    tier = "db-f1-micro"

    ip_configuration {
      ipv4_enabled    = false # Pas d'IP publique
      private_network = "projects/payflow-fintech-prod/global/networks/default"
      ssl_mode        = "TRUSTED_CLIENT_CERTIFICATE_REQUIRED" # TLS + certificat client obligatoires
    }

    backup_configuration {
      enabled                        = true
      point_in_time_recovery_enabled = true
      start_time                     = "02:00"
    }

    # Journalisation et audit (traçabilité exigée pour une base de paiements)
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_duration"
      value = "on"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }
    database_flags {
      name  = "log_temp_files"
      value = "0"
    }
    database_flags {
      name  = "log_min_duration_statement"
      value = "-1"
    }
    database_flags {
      name  = "cloudsql.enable_pgaudit"
      value = "on"
    }
  }
}
