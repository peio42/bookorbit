# Story Guides FR beta build

This is downstream packaging for an unofficial modified version of the upstream application. Application source is pinned to [16ffe2c8bfcded642937c5e46ab0fa68835b5e0f](https://github.com/peio42/bookorbit/tree/16ffe2c8bfcded642937c5e46ab0fa68835b5e0f). The running image records the exact packaging commit separately in its OCI labels. The app builds from a Git archive of the pinned implementation using its original Dockerfile and frozen pnpm workspace dependencies. Upstream license, copyright and attribution notices accompany the image. Obtain distribution clearance before enabling release. The original source includes upstream branding and its own legal links, so the build-only workflow uploads qualification metadata and keeps the image on its ephemeral runner.

## Fresh installation after release

Use Docker Engine with Compose v2. Create a fresh directory, copy this `compose.yaml` from the exact published packaging revision and create an empty `books` directory. Obtain the OCI index digest from the published qualification record, then create an owner-only `.env`. These commands generate independent local credentials. Replace the digest placeholder before starting.

```sh
set -eu
umask 077
mkdir -p books
test ! -e .env
{
  printf 'APP_IMAGE=ghcr.io/peio42/story-guides-fr@sha256:<qualified-index-digest>\n'
  printf 'APP_URL=http://127.0.0.1:6300\n'
  for name in POSTGRES_PASSWORD JWT_SECRET SETUP_BOOTSTRAP_TOKEN AI_ENCRYPTION_KEY; do
    printf '%s=%s\n' "$name" "$(openssl rand -hex 32)"
  done
} > .env
docker compose -p story-guides-fr pull
docker compose -p story-guides-fr up -d --wait
docker compose -p story-guides-fr ps
```

Open `http://127.0.0.1:6300` on the host. For a remote server, use an SSH local forward to that listener or a separately configured private HTTPS reverse proxy. Set `APP_URL` to the canonical browser origin before setup if you use a proxy. Retrieve the setup token securely from the local `.env`. Configure your own AI provider and Fast and Careful models through the application administration interface only after setup. Account and model configuration are separate from existing installations. The PostgreSQL service has no host port.

Docker selects native Linux amd64 or arm64 from the index. On Synology, use a NAS model that supports Container Manager with Compose and one of those CPU architectures. Use a separate Project, resource names, host library path and web port. Through SSH on a NAS the same Compose commands apply if available. Match `PUID` and `PGID` to a NAS account with read access to the book folder. Keep the listener private, and choose a trusted HTTPS proxy or SSH forward for access off the host. 32-bit ARM is outside scope.

## Database upgrade and rollback

Rehearse with a disposable copy of your database, application volume and matching `.env`. Stop the source app for a consistent checkpoint, dump PostgreSQL while the database is running and save the application data volume and encryption configuration. Store all copies privately. Confirm the PostgreSQL major version, required extensions and matching collation. Reset a failed rehearsal by restoring those paired pre-upgrade copies onto fresh volumes and starting the previous image by its digest. Avoid opening a migrated volume with an older image. Never use `docker compose down -v` against data you plan to keep. Keep the backup until verification is complete.

The beta checks target PostgreSQL 18 Trixie and rehearse a disposable 3.13.0 upgrade. Native reader behavior depends on an official compatible client, the proper HTTPS origin and normal device attestation. The Compose smoke does not qualify desktop or NAS load, third-party providers, signed Android/iOS sessions or your libraries. Default rollout is a separate installation.

## Anonymous read and traceability

Read the online index from a clean Docker configuration, with no registry credentials, once the package is public. Compare both published tags with the reviewed digest and inspect the native platform entries. Use the digest in Compose. `beta` is a moving reference. The `16ffe2c8` revision tag must retain its original digest.

```sh
docker_config=$(mktemp -d)
image=ghcr.io/peio42/story-guides-fr
docker --config "$docker_config" buildx imagetools inspect "$image:16ffe2c8"
docker --config "$docker_config" buildx imagetools inspect "$image:beta"
docker --config "$docker_config" pull "$image@sha256:<qualified-index-digest>"
rm -r -- "$docker_config"
```

The exact application tree, packaging tree and build instructions must be available from the release's source offer. Record the multi-platform index digest, the two image manifests, the packaging commit and the SBOM/provenance descriptors alongside the release. Preserve the accompanying license and attribution notices and the modification notice when redistributing.
