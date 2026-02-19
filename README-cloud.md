# Cloud Storage Minimal Demo

This workspace contains a minimal cloud-storage demo using local disk storage and JWT auth.

Folders:
- `cloud-server/` — Express backend (SQLite, uploads saved to `cloud-server/storage/`)
- `cloud-client/` — Static client UI served by the server

Quick start:

```bash
cd cloud-server
npm install
node db.js    # initialize sqlite
npm start
# open http://localhost:4000/
```

Notes:
- This is a simple demo. For production, use S3 or MinIO, enable HTTPS, add rate-limiting, virus scanning, and stronger security.

S3 / MinIO support:

- To enable S3/MinIO storage set environment variables before starting the server:

```bash
export S3_BUCKET=my-bucket
export AWS_ACCESS_KEY_ID=...
export AWS_SECRET_ACCESS_KEY=...
export AWS_REGION=us-east-1
# For MinIO or custom endpoint:
export S3_ENDPOINT=https://play.min.io:9000
```

When S3 is configured, uploads stream directly to the bucket and downloads return short signed URLs.

ClamAV integration:

- This demo can scan uploads with ClamAV before storing. Install ClamAV on the server and ensure `clamscan` (or `clamdscan`) is in PATH.
- On Debian/Ubuntu:

```bash
sudo apt update
sudo apt install -y clamav clamav-daemon
sudo systemctl stop clamav-freshclam
sudo freshclam
sudo systemctl start clamav-freshclam
```

- On Windows, install ClamAV and ensure `clamscan.exe` is available in PATH.
- If ClamAV is not available the upload will fail with an antivirus error; you can disable scanning by editing server code (not recommended).
