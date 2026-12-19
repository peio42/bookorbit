"""Verify native BuildKit exports and assemble a byte-stable OCI index."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
IMAGE_CONFIG = "application/vnd.oci.image.config.v1+json"
EMPTY_CONFIG = "application/vnd.oci.empty.v1+json"
ATTESTATION = "application/vnd.docker.attestation.manifest.v1+json"
INTOTO = "application/vnd.in-toto+json"
ANNOTATIONS = "org.opencontainers.image.ref.name"
REF_DIGEST = "vnd.docker.reference.digest"
REF_TYPE = "vnd.docker.reference.type"
PREDICATE = "in-toto.io/predicate-type"
SBOM = "https://spdx.dev/Document"
PROVENANCE = {"https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"}
ARCHES = ("amd64", "arm64")
SHA = re.compile(r"sha256:[0-9a-f]{64}")
REV = re.compile(r"[0-9a-f]{40}")
PUBLIC_NAME = re.compile(
    r"pkg:docker/(?:(?:docker\.io|ghcr\.io)/)?peio42/(?:bookorbit|story-guides-fr)"
    r"(?:@(?:16ffe2c8|beta|sha256(?::|%3A)[0-9a-f]{64}))?"
    r"(?:\?platform=linux(?:/|%2F)(?:amd64|arm64)(?:(?:/|%2F)v8)?)?"
)


class ValidationError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise ValidationError(message)


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def valid_sha(value):
    return isinstance(value, str) and SHA.fullmatch(value) is not None


def blob_path(layout, digest):
    require(valid_sha(digest), "Invalid blob digest")
    return layout / "blobs/sha256" / digest[7:]


def blob(layout, descriptor, parse=False):
    require(isinstance(descriptor, dict) and type(descriptor.get("size")) is int
            and descriptor["size"] >= 0, "Invalid blob descriptor")
    path = blob_path(layout, descriptor.get("digest"))
    with path.open("rb") as stream:
        actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    require(actual == descriptor["digest"] and path.stat().st_size == descriptor["size"],
            f"Digest or size mismatch for {descriptor['digest']}")
    return json.loads(path.read_bytes()) if parse else path


def native(descriptors, arch):
    require(isinstance(descriptors, list) and all(
        isinstance(item, dict) and isinstance(item.get("platform"), dict)
        and isinstance(item.get("annotations", {}), dict) and valid_sha(item.get("digest"))
        for item in descriptors
    ), "Malformed platform descriptors")
    images = [item for item in descriptors if item["platform"].get("os") == "linux"]
    require(len(images) == 1 and images[0]["platform"].get("architecture") == arch
            and images[0].get("mediaType") == MANIFEST, f"Expected exactly one linux/{arch} image manifest")
    image = images[0]
    siblings = [item for item in descriptors if item is not image]
    require(siblings and all(
        item.get("mediaType") == MANIFEST and (item["platform"].get("os"), item["platform"].get("architecture")) == ("unknown", "unknown")
        and item.get("annotations", {}).get(REF_TYPE) == "attestation-manifest"
        and item["annotations"].get(REF_DIGEST) == image["digest"]
        for item in siblings
    ), f"Missing or unbound BuildKit attestation descriptor for {arch}")
    return image, siblings


def write_layout(layout, manifests):
    layout.mkdir(exist_ok=True, parents=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    (layout / "index.json").write_bytes(encode({"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests}))


def same_descriptor(subject, image):
    return isinstance(subject, dict) and all(subject.get(key) == image[key] for key in ("mediaType", "digest", "size"))


def diagnostic(arch, image, config, entry, attestation, layer, statement, path):
    def safe_digest(value):
        return value if valid_sha(value) else "<invalid or absent>"

    def safe_predicate(value):
        return value if isinstance(value, str) and value in PROVENANCE | {SBOM} else "<unsupported or absent>"

    def describe_subject(subject):
        if not isinstance(subject, dict):
            return {"name": "<malformed>", "sha256": "<invalid or absent>"}
        name = subject.get("name")
        digests = subject.get("digest")
        digest = digests.get("sha256") if isinstance(digests, dict) else None
        return {
            "name": name if isinstance(name, str) and (name == "_" or PUBLIC_NAME.fullmatch(name)) else "<redacted>",
            "sha256": safe_digest("sha256:" + digest if isinstance(digest, str) else None),
        }

    subjects = statement.get("subject")
    target = attestation.get("subject")
    annotation = layer.get("annotations")
    record = {
        "architecture": arch,
        "predicate_type": safe_predicate(statement.get("predicateType")),
        "image_manifest_digest": image["digest"],
        "image_config_digest": config["digest"],
        "attestation_descriptor": {
            "digest": entry["digest"], "mediaType": MANIFEST, "platform": "unknown/unknown",
            "annotations": {REF_TYPE: "attestation-manifest", REF_DIGEST: entry["annotations"][REF_DIGEST]},
        },
        "attestation_manifest_subject": (
            {"digest": safe_digest(target.get("digest")), "matches_image_descriptor": same_descriptor(target, image)}
            if isinstance(target, dict) else None
        ),
        "attestation_artifact_type": ATTESTATION if attestation.get("artifactType") == ATTESTATION else None,
        "predicate_layer": {
            "digest": layer["digest"], "mediaType": INTOTO if layer.get("mediaType") == INTOTO else "<unsupported>",
            "annotations": {PREDICATE: safe_predicate(annotation.get(PREDICATE) if isinstance(annotation, dict) else None)},
        },
        "statement_subject_count": len(subjects) if isinstance(subjects, list) else None,
        "statement_subjects": [describe_subject(item) for item in subjects[:12]] if isinstance(subjects, list) else None,
    }
    line = json.dumps(record, sort_keys=True)
    print(line, file=sys.stderr)
    if path:
        with path.open("a", encoding="utf-8") as stream:
            stream.write(line + "\n")


def validate_statement(statement, layer, known_digests, oci_bound):
    require(statement.get("_type") in ("https://in-toto.io/Statement/v1", "https://in-toto.io/Statement/v0.1"),
            "Unsupported in-toto statement type")
    predicate = statement.get("predicateType")
    require(isinstance(predicate, str) and predicate in PROVENANCE | {SBOM},
            "Unsupported in-toto predicate type")
    require(isinstance(statement.get("predicate"), dict) and statement["predicate"], "Missing or malformed predicate body")
    annotations = layer.get("annotations", {})
    require(isinstance(annotations, dict) and annotations.get(PREDICATE, predicate) == predicate,
            "Predicate layer annotation disagrees with its statement")
    subjects = statement.get("subject")
    require(isinstance(subjects, list), "Missing or malformed in-toto subject list")
    # Untagged OCI exports have no BuildKit default subjects. Only an exact OCI manifest subject can carry this binding.
    require(subjects or oci_bound, "Empty in-toto subject list requires an exact OCI attestation manifest subject")
    for subject in subjects:
        require(isinstance(subject, dict) and isinstance(subject.get("name"), str) and subject["name"].strip(),
                "Malformed in-toto subject")
        digests = subject.get("digest")
        require(isinstance(digests, dict) and set(digests) == {"sha256"} and isinstance(digests["sha256"], str)
                and valid_sha("sha256:" + digests["sha256"]), "Malformed in-toto subject digest")
        require("sha256:" + digests["sha256"] in known_digests,
                "In-toto digest is outside the verified image manifest, configuration and layers")
    return predicate


def verify_platform(layout, descriptors, arch, source, packaging, diagnostics=None, attestation_dir=None):
    image, attestations = native(descriptors, arch)
    manifest = blob(layout, image, parse=True)
    require(manifest.get("schemaVersion") == 2 and manifest.get("mediaType") == MANIFEST
            and isinstance(manifest.get("layers"), list)
            and manifest.get("config", {}).get("mediaType") == IMAGE_CONFIG, "Malformed native image manifest")
    image_config = manifest["config"]
    config = blob(layout, image_config, parse=True)
    labels = config.get("config", {}).get("Labels", {})
    require((config.get("os"), config.get("architecture")) == ("linux", arch), "Image config platform mismatch")
    require(labels.get("org.opencontainers.image.revision") == source
            and labels.get("io.github.peio42.packaging.revision") == packaging, "Image config revision labels mismatch")
    diff_ids = config.get("rootfs", {}).get("diff_ids")
    require(isinstance(diff_ids, list) and len(diff_ids) == len(manifest["layers"]) and all(map(valid_sha, diff_ids)),
            "Image config layer IDs are malformed or do not match the layer count")
    for layer in manifest["layers"]:
        blob(layout, layer)
    known_digests = {image["digest"], image_config["digest"], *(layer["digest"] for layer in manifest["layers"])}
    predicates = set()
    validated_layers = []
    for entry in attestations:
        attestation = blob(layout, entry, parse=True)
        require(attestation.get("schemaVersion") == 2 and attestation.get("mediaType") == MANIFEST
                and isinstance(attestation.get("layers"), list) and attestation["layers"],
                "Malformed attestation manifest")
        att_config = attestation["config"]
        blob(layout, att_config)
        oci_bound = attestation.get("artifactType") == ATTESTATION and same_descriptor(attestation.get("subject"), image)
        if attestation.get("artifactType") == ATTESTATION:
            require(att_config.get("mediaType") == EMPTY_CONFIG and att_config["digest"] == sha(b"{}"),
                    "OCI attestation does not use the empty config")
        else:
            require("artifactType" not in attestation and "subject" not in attestation
                    and att_config.get("mediaType") == IMAGE_CONFIG, "Unsupported attestation manifest storage")
        for layer in attestation["layers"]:
            statement = blob(layout, layer, parse=True)
            require(isinstance(statement, dict), "Malformed in-toto statement")
            diagnostic(arch, image, image_config, entry, attestation, layer, statement, diagnostics)
            require(layer.get("mediaType") == INTOTO, "Unexpected attestation layer media type")
            require(attestation.get("artifactType") != ATTESTATION or oci_bound,
                    "OCI attestation manifest subject does not match the native image descriptor")
            predicate = validate_statement(statement, layer, known_digests, oci_bound)
            predicates.add(predicate)
            validated_layers.append((predicate, layer["digest"]))
    require(SBOM in predicates and predicates.intersection(PROVENANCE), "Required SPDX SBOM or SLSA provenance is missing")
    if attestation_dir:
        attestation_dir.mkdir(parents=True, exist_ok=True)
        for predicate, digest in validated_layers:
            name = "sbom" if predicate == SBOM else "provenance"
            (attestation_dir / f"{name}-{digest[7:19]}.json").write_bytes(blob_path(layout, digest).read_bytes())
    return {"descriptors": [image, *attestations], "config_digest": image_config["digest"], "diff_ids": diff_ids,
            "predicates": sorted(predicates)}


def prepare(args):
    with tarfile.open(args.archive) as source:
        require(all(entry.isfile() or entry.isdir() for entry in source.getmembers()), "OCI archive contains a non-file member")
        source.extractall(args.layout, filter="data")
    root = json.loads((args.layout / "index.json").read_bytes())["manifests"]
    descriptors = blob(args.layout, root[0], parse=True)["manifests"] if len(root) == 1 and root[0]["mediaType"] == INDEX else root
    checked = verify_platform(args.layout, descriptors, args.arch, args.source, args.packaging, args.diagnostics, args.attestation_dir)
    base_index = json.loads(args.base.read_bytes())
    base = [item["digest"] for item in base_index["manifests"]
            if item.get("platform", {}).get("os") == "linux" and item["platform"]["architecture"] == args.arch]
    require(len(base) == 1 and valid_sha(base[0]), "Missing or invalid base platform digest")
    meta = {"source": args.source, "packaging": args.packaging, "architecture": args.arch,
            "node_base_platform_digest": base[0], **checked}
    args.metadata.write_text(json.dumps(meta, indent=2) + "\n")
    image = checked["descriptors"][0]
    write_layout(args.runtime, [{**image, "annotations": {ANNOTATIONS: "qualified"}}])
    (args.runtime / "blobs").symlink_to(args.layout.resolve() / "blobs", target_is_directory=True)


def summarize(args):
    platforms = {}
    descriptors = []
    for arch in ARCHES:
        meta = json.loads((args.evidence / f"evidence-{arch}" / "platform.json").read_bytes())
        require((meta["source"], meta["packaging"], meta["architecture"]) == (args.source, args.packaging, arch),
                f"Qualification metadata revision or architecture mismatch for {arch}")
        image, attest = native(meta["descriptors"], arch)
        platforms[arch] = meta
        descriptors.extend([image, *sorted(attest, key=lambda item: item["digest"])])
    index = encode({"schemaVersion": 2, "mediaType": INDEX, "manifests": descriptors,
                    "annotations": {"org.opencontainers.image.revision": args.source,
                                    "io.github.peio42.packaging.revision": args.packaging}})
    if args.layouts:
        index_digest = sha(index)
        destination = args.destination
        write_layout(destination, [{"mediaType": INDEX, "digest": index_digest, "size": len(index),
                                    "annotations": {ANNOTATIONS: "qualified"}}])
        blob_path(destination, index_digest).parent.mkdir(parents=True, exist_ok=True)
        for arch in ARCHES:
            src = args.layouts / f"image-{arch}" / "layout"
            for file in (src / "blobs/sha256").iterdir():
                require(valid_sha(f"sha256:{file.name}") and file.is_file(), "Unexpected OCI blob")
                target = blob_path(destination, f"sha256:{file.name}")
                if not target.exists():
                    os.link(file, target)
        for arch, meta in platforms.items():
            checked = verify_platform(destination, meta["descriptors"], arch, args.source, args.packaging)
            require(all(meta.get(key) == value for key, value in checked.items()),
                    f"Qualified image metadata changed for {arch}")
        blob_path(destination, index_digest).write_bytes(index)
    if args.index:
        args.index.write_bytes(index)
    print(sha(index))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--source", required=True)
    parser.add_argument("--packaging", required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    unpack = modes.add_parser("prepare")
    unpack.add_argument("--arch", choices=ARCHES, required=True)
    for name in ("archive", "layout", "runtime", "metadata", "base"):
        unpack.add_argument(f"--{name}", type=Path, required=True)
    unpack.add_argument("--attestation-dir", type=Path)
    unpack.add_argument("--diagnostics", type=Path)
    combine = modes.add_parser("index")
    combine.add_argument("--evidence", type=Path, required=True)
    for name in ("index", "layouts", "destination"):
        combine.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    if not REV.fullmatch(args.source) or not REV.fullmatch(args.packaging):
        parser.error("Expected full Git commit identities")
    try:
        if args.mode == "prepare":
            prepare(args)
        else:
            if bool(args.layouts) != bool(args.destination):
                parser.error("--layouts and --destination must be used together")
            summarize(args)
    except ValidationError as error:
        raise SystemExit(f"OCI validation failed: {error}") from None
    except (AttributeError, IndexError, KeyError, OSError, TypeError, ValueError, tarfile.TarError):
        raise SystemExit("OCI validation failed: malformed or unreadable OCI metadata") from None


if __name__ == "__main__":
    main()
