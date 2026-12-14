# OmniLink-Backend

## Prerequisites

Install required build tools and C libraries (Ubuntu / WSL):

```bash
sudo apt update && sudo apt install -y gcc make libsqlite3-dev libssl-dev libcurl4-openssl-dev libcrypt-dev
```

## Usage

### 1. MinIO

* Install MinIO with Docker container:
  * You can follow the MinIO official documentation to set up the environment: [MinIO Official Document](https://docs.min.io/aistor/installation/container/install/)
  * If you need to change the default password, adjust the command with `MINIO_ROOT_USER` and `MINIO_ROOT_PASSWORD`, for example:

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

### 2. Backend

* Copy `.env.example` to `.env` (`cp .env.example .env`) and fill in your config values.
* Execute steps:
  1. `set -a && source .env && set +a`
  2. `make server`
  3. `./omnilink_server`
