"""Evidence storage: local disk (dev) or S3 ap-south-1 (production).
Set VAST_EVIDENCE_BUCKET to enable S3 (requires boto3 + IAM role/keys)."""
import os


def put_evidence(tenant_id: str, evidence_id: str, filename: str, content: bytes) -> str:
    bucket = os.environ.get("VAST_EVIDENCE_BUCKET")
    key = f"{tenant_id}/{evidence_id}/{filename}"
    if bucket:
        import boto3  # production-only dependency
        boto3.client("s3", region_name=os.environ.get("AWS_REGION", "ap-south-1")).put_object(
            Bucket=bucket, Key=key, Body=content,
            ServerSideEncryption="aws:kms")
        return f"s3://{bucket}/{key}"
    base = os.environ.get("VAST_EVIDENCE_DIR", "evidence-store")
    path = os.path.join(base, tenant_id, evidence_id, filename)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(content)
    return path
