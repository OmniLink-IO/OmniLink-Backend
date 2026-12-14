# OmniLink-Backend

## Prerequisites

Install required build tools and C libraries (Ubuntu / WSL):

```bash
sudo apt update && sudo apt install -y gcc make libsqlite3-dev libssl-dev libcurl4-openssl-dev libcrypt-dev
```

## Usage

### 1. MinIO

* Install MinIO with Docker container (or connect to a remote MinIO server via VPN):
  * You can follow the MinIO official documentation to set up the environment: [MinIO Official Document](https://docs.min.io/aistor/installation/container/install/)
  * If you need to change the default password, adjust the command with `MINIO_ROOT_USER` and `MINIO_ROOT_PASSWORD` (at least 8 characters), for example:

    ```bash
    docker run -dt                                           \
      -p 9000:9000 -p 9001:9001                              \
      -e "MINIO_ROOT_USER=omnilink_admin"                    \
      -e "MINIO_ROOT_PASSWORD=your_strong_password"          \
      -v $HOME/minio/data:/mnt/data                          \
      -v $HOME/minio/minio.license:/minio.license            \
      -v $HOME/minio/certs:/etc/minio/certs                  \
      --name "aistor-server"                                 \
      quay.io/minio/aistor/minio:latest minio server /mnt/data \
      --console-address ":9001"                              \
      --license /minio.license                               \
      --certs-dir /etc/minio/certs

    docker logs aistor-server
    ```

  * Ports:
    * `:9000` — S3 API (used by `omnilink_server`)
    * `:9001` — Web Console (for browser management & Access Keys)

### 2. Environment Variables (`.env`)

Copy `.env.example` to `.env` and fill in your configuration:

```bash
cp .env.example .env
```

```env
# Initial Admin Account (required when users table is empty; 8–72 bytes)
# Wrap with single quotes if your password contains special characters like $, #, !
OMNILINK_ADMIN_PASSWORD='your_admin_password'

# SQLite3 Database (optional override)
OMNILINK_DB_PATH=data/omnilink.db
OMNILINK_SCHEMA_PATH=sql/schema.sql

# MinIO S3 Object Storage (all required; use port 9000)
MINIO_ENDPOINT=your_MinIO_endpoint
MINIO_ACCESS_KEY=your_access_key
MINIO_SECRET_KEY=your_secret_key
MINIO_BUCKET=your_MinIO_bucket
MINIO_REGION=your_MinIO_region
MINIO_TIMEOUT_SEC=your_MinIO_timeout_sec
```

### 3. Build & Run

```bash
set -a && source .env && set +a
make server
./omnilink_server
```

## Testing

Load `.env` first (required for `test_minio` to connect to MinIO), then run the test suites:

```bash
set -a && source .env && set +a

# Run all 5 test suites (db, auth, h_auth, net, minio)
make test

# Run only the MinIO integration test
make test-minio
```

Clean build & test artifacts:

```bash
make clean
```
