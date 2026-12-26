"""Persistent release artifact storage for TapeSense updates.

The production backend uses any S3-compatible private bucket (Cloudflare R2 in
the documented deployment). Credentials are read only from the environment and
never persisted in PostgreSQL. Local storage remains available for development.
"""
from __future__ import annotations

import os
import re
import uuid
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit


class ReleaseStorageError(RuntimeError):
    """Raised when release storage is unavailable or misconfigured."""


def configured_backend() -> str:
    backend = os.environ.get("RELEASE_STORAGE_BACKEND", "local").strip().lower()
    if backend not in {"local", "s3"}:
        raise ReleaseStorageError("RELEASE_STORAGE_BACKEND deve essere 'local' o 's3'")
    return backend


def _required_env(name: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise ReleaseStorageError(f"Variabile obbligatoria mancante: {name}")
    return value


def _validate_object_key(value: str) -> str:
    key = value.strip().replace("\\", "/")
    if (
        not key
        or len(key) > 1024
        or key.startswith("/")
        or any(part in {"", ".", ".."} for part in key.split("/"))
        or not re.fullmatch(r"[A-Za-z0-9._/-]+", key)
    ):
        raise ReleaseStorageError("Chiave oggetto release non valida")
    return key


@dataclass(frozen=True)
class S3ReleaseConfig:
    endpoint_url: str
    region: str
    bucket: str
    access_key_id: str
    secret_access_key: str
    prefix: str
    download_ttl_seconds: int

    @classmethod
    def from_environment(cls) -> "S3ReleaseConfig":
        endpoint = _required_env("RELEASE_S3_ENDPOINT_URL").rstrip("/")
        parsed = urlsplit(endpoint)
        if (
            parsed.scheme != "https"
            or not parsed.netloc
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise ReleaseStorageError("RELEASE_S3_ENDPOINT_URL deve essere un URL HTTPS valido")

        bucket = _required_env("RELEASE_S3_BUCKET")
        if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket):
            raise ReleaseStorageError("RELEASE_S3_BUCKET non valido")

        prefix = _validate_object_key(
            os.environ.get("RELEASE_S3_PREFIX", "tapesense/releases").strip("/")
        )
        try:
            ttl = int(os.environ.get("RELEASE_DOWNLOAD_URL_TTL_SECONDS", "300"))
        except ValueError as exc:
            raise ReleaseStorageError("RELEASE_DOWNLOAD_URL_TTL_SECONDS non valido") from exc
        if not 60 <= ttl <= 900:
            raise ReleaseStorageError("La durata URL firmato deve essere tra 60 e 900 secondi")

        return cls(
            endpoint_url=endpoint,
            region=os.environ.get("RELEASE_S3_REGION", "auto").strip() or "auto",
            bucket=bucket,
            access_key_id=_required_env("RELEASE_S3_ACCESS_KEY_ID"),
            secret_access_key=_required_env("RELEASE_S3_SECRET_ACCESS_KEY"),
            prefix=prefix,
            download_ttl_seconds=ttl,
        )


class S3ReleaseStorage:
    def __init__(self, config: S3ReleaseConfig, client=None):
        self.config = config
        self._client = client

    @property
    def client(self):
        if self._client is None:
            try:
                import boto3
                from botocore.config import Config
            except ImportError as exc:
                raise ReleaseStorageError("Dipendenza boto3 non installata") from exc
            self._client = boto3.client(
                "s3",
                endpoint_url=self.config.endpoint_url,
                region_name=self.config.region,
                aws_access_key_id=self.config.access_key_id,
                aws_secret_access_key=self.config.secret_access_key,
                config=Config(signature_version="s3v4", s3={"addressing_style": "path"}),
            )
        return self._client

    def object_key(self, version: str, sha256: str) -> str:
        if not re.fullmatch(r"[0-9a-f]{64}", sha256):
            raise ReleaseStorageError("SHA-256 release non valido")
        return _validate_object_key(
            f"{self.config.prefix}/{version}/TapeSense-{sha256[:16]}-{uuid.uuid4().hex[:12]}.exe"
        )

    def upload_release(self, source: Path, *, version: str, sha256: str, size: int) -> str:
        key = self.object_key(version, sha256)
        try:
            self.client.upload_file(
                str(source),
                self.config.bucket,
                key,
                ExtraArgs={
                    "ContentType": "application/octet-stream",
                    "CacheControl": "private, no-store",
                    "Metadata": {"sha256": sha256, "version": version},
                },
            )
            head = self.client.head_object(Bucket=self.config.bucket, Key=key)
            remote_size = int(head.get("ContentLength", -1))
            remote_digest = str(head.get("Metadata", {}).get("sha256", "")).lower()
            if remote_size != size or remote_digest != sha256:
                raise ReleaseStorageError("Verifica dell'oggetto caricato non riuscita")
        except Exception as exc:
            try:
                self.client.delete_object(Bucket=self.config.bucket, Key=key)
            except Exception:
                pass
            if isinstance(exc, ReleaseStorageError):
                raise
            raise ReleaseStorageError("Upload o verifica della release non riusciti") from exc
        return key

    def delete_release(self, object_key: str) -> None:
        self.client.delete_object(
            Bucket=self.config.bucket,
            Key=_validate_object_key(object_key),
        )

    def presigned_download_url(self, object_key: str, filename: str) -> str:
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", filename):
            raise ReleaseStorageError("Nome file release non valido")
        return self.client.generate_presigned_url(
            "get_object",
            Params={
                "Bucket": self.config.bucket,
                "Key": _validate_object_key(object_key),
                "ResponseContentDisposition": f'attachment; filename="{filename}"',
                "ResponseContentType": "application/octet-stream",
            },
            ExpiresIn=self.config.download_ttl_seconds,
        )


@lru_cache(maxsize=1)
def configured_s3_storage() -> S3ReleaseStorage:
    if configured_backend() != "s3":
        raise ReleaseStorageError("Backend release S3 non configurato")
    return S3ReleaseStorage(S3ReleaseConfig.from_environment())
