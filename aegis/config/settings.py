"""Configuration settings for AEGIS using Pydantic Settings."""

from functools import lru_cache
from typing import List, Optional
from pydantic_settings import BaseSettings, SettingsConfigDict
from pydantic import Field


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore"
    )

    # Application Configuration
    APP_NAME: str = Field(default="AEGIS", description="Application name")
    APP_VERSION: str = Field(default="0.3.0", description="Application version")
    APP_ENV: str = Field(default="development", description="Environment (development/production/testing)")
    DEBUG: bool = Field(default=True, description="Debug mode")
    LOG_LEVEL: str = Field(default="INFO", description="Logging level")

    # API Configuration
    API_HOST: str = Field(default="0.0.0.0", description="API host")
    API_PORT: int = Field(default=8000, description="API port")
    CORS_ORIGINS: List[str] = Field(
        default=["*"],
        description="Allowed CORS origins"
    )

    # Dashboard Configuration
    DASHBOARD_PORT: int = Field(default=8501, description="Streamlit dashboard port")
    AEGIS_API_URL: str = Field(default="http://localhost:8000", description="AEGIS API URL for dashboard")

    # Data and Model Storage Paths
    DATA_RAW_DIR: str = Field(default="data/raw", description="Directory for raw CIC-IDS2017 CSV files")
    DATA_PROCESSED_DIR: str = Field(default="data/processed", description="Directory for processed Parquet datasets")
    MODELS_DIR: str = Field(default="models", description="Directory for trained model weights and scalers")

    # Detection Engine Thresholds & Hyperparameters
    DETECTION_KNOWN_ATTACK_THRESHOLD: float = Field(
        default=0.70,
        ge=0.0,
        le=1.0,
        description="Confidence threshold for classifying known attacks"
    )
    DETECTION_ANOMALY_THRESHOLD: float = Field(
        default=0.55,
        ge=0.0,
        le=1.0,
        description="Fused score threshold for behavioral anomaly detection"
    )
    DETECTION_ANOMALY_FUSION_WEIGHT_AE: float = Field(
        default=0.50,
        ge=0.0,
        le=1.0,
        description="Weight for Autoencoder reconstruction error in anomaly fusion"
    )
    DETECTION_ANOMALY_FUSION_WEIGHT_IF: float = Field(
        default=0.50,
        ge=0.0,
        le=1.0,
        description="Weight for Isolation Forest in anomaly fusion"
    )
    DETECTION_SUPERVISED_BACKEND: str = Field(
        default="random_forest",
        description="Supervised model backend: random_forest, hist_gradient_boosting, or lightgbm"
    )

    # Streaming / Kafka Configuration (Phase 3)
    KAFKA_BOOTSTRAP_SERVERS: str = Field(
        default="localhost:9092",
        description="Kafka bootstrap servers connection string"
    )
    KAFKA_EVENTS_TOPIC: str = Field(
        default="aegis.events",
        description="Kafka topic for incoming network telemetry events"
    )
    KAFKA_ALERTS_TOPIC: str = Field(
        default="aegis.alerts",
        description="Kafka topic for published threat/anomaly alerts"
    )
    KAFKA_CONSUMER_GROUP_ID: str = Field(
        default="aegis-detection-group",
        description="Kafka consumer group identifier"
    )
    STREAMING_MODE: str = Field(
        default="auto",
        description="Streaming mode: 'auto' (detect Kafka, fallback to local), 'kafka', or 'local'"
    )

    # Threat Intelligence & MITRE Configuration (Phase 4)
    MOCK_ENRICHMENT_MODE: bool = Field(default=True, description="Fallback to mock/cached threat intel")
    THREAT_INTEL_CACHE_TTL_SECONDS: int = Field(default=86400, description="Threat intel cache TTL in seconds (default: 24h)")
    IOC_CACHE_DB_PATH: str = Field(default="data/ioc_cache.db", description="SQLite database path for IOC threat intel cache")
    QUERY_PRIVATE_IPS_EXTERNALLY: bool = Field(default=False, description="Allow external API queries for RFC1918/private IPs (default: False)")
    OTX_ENABLED: bool = Field(default=False, description="Enable AlienVault OTX Threat Intelligence API")
    OTX_API_KEY: Optional[str] = Field(default=None, description="AlienVault OTX API Key")
    OTX_TIMEOUT_SECONDS: float = Field(default=3.0, description="AlienVault OTX HTTP request timeout in seconds")
    VIRUSTOTAL_API_KEY: Optional[str] = Field(default=None, description="VirusTotal API Key")
    ABUSEIPDB_API_KEY: Optional[str] = Field(default=None, description="AbuseIPDB API Key")

    # SOAR Playbook Configuration (for Phase 5)
    ENABLE_SOAR_AUTO_RESPONSE: bool = Field(default=False, description="Enable automatic SOAR mitigation")
    MOCK_MITIGATION_MODE: bool = Field(default=True, description="Run SOAR mitigation actions in mock mode")

    # Fraud & Graph GNN Configuration (Phase 6)
    FRAUD_DETECTION_BACKEND: str = Field(default="auto", description="Fraud backend: 'auto', 'graphsage', or 'graph_baseline'")
    FRAUD_RING_MIN_ACCOUNTS: int = Field(default=3, ge=2, description="Minimum interconnected accounts to qualify as a fraud ring")
    FRAUD_RING_RISK_THRESHOLD: float = Field(default=0.65, ge=0.0, le=1.0, description="Risk score threshold for high-severity fraud ring")
    FRAUD_GNN_HIDDEN_DIM: int = Field(default=32, description="Hidden layer dimension for GraphSAGE model")
    FRAUD_GNN_MODEL_PATH: str = Field(default="models/fraud_graphsage.pt", description="Path to trained GraphSAGE model artifact")

    # LLM Cybersecurity Copilot Configuration (Phase 7)
    COPILOT_ENABLED: bool = Field(default=False, description="Enable live external LLM provider")
    COPILOT_PROVIDER: str = Field(default="offline_template", description="LLM provider: 'offline_template', 'mock_llm', 'openai', 'custom_http'")
    COPILOT_API_KEY: Optional[str] = Field(default=None, description="API key for external LLM provider (never exposed)")
    COPILOT_MODEL: str = Field(default="gpt-4o-mini", description="LLM model identifier")
    COPILOT_API_URL: Optional[str] = Field(default=None, description="Custom HTTP endpoint for LLM API")
    COPILOT_TIMEOUT_SECONDS: float = Field(default=10.0, description="LLM request timeout in seconds")
    COPILOT_CACHE_DB_PATH: str = Field(default="data/copilot_reports.db", description="SQLite database for copilot report caching")

    # Database Configuration
    DATABASE_URL: str = Field(default="sqlite:///./aegis.db", description="Database connection URL")


@lru_cache()
def get_settings() -> Settings:
    """Cached singleton for application settings."""
    return Settings()

