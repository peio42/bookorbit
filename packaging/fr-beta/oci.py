"""Verify native BuildKit exports and assemble a byte-stable OCI index."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tarfile

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
ANNOTATIONS = "org.opencontainers.image.ref.name"
ARCHES = ("amd64", "arm64")
SHA = re.compile(r"sha256:[0-9a-f]{64}")
REV = re.compile(r"[0-9a-f]{40}")


def encode(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def sha(data):
    return "sha256:" + hashlib.sha256(data).hexdigest()


def blob_path(layout, digest):
    if not SHA.fullmatch(digest):
        raise ValueError(f"Invalid digest {digest}")
    return layout / "blobs/sha256" / digest[7:]


def blob(layout, descriptor, parse=False):
    path = blob_path(layout, descriptor["digest"])
    with path.open("rb") as stream:
        actual = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    if actual != descriptor["digest"] or path.stat().st_size != descriptor["size"]:
        raise ValueError(f"Invalid blob {descriptor['digest']}")
    return json.loads(path.read_bytes()) if parse else path


def native(descriptors, arch):
    images = [item for item in descriptors if item.get("platform", {}).get("os") == "linux"]
    if len(images) != 1 or images[0]["platform"]["architecture"] != arch:
        raise ValueError(f"Expected exactly one linux/{arch} image")
    image = images[0]
    siblings = [item for item in descriptors if item is not image]
    if not siblings or any(
        item["mediaType"] != MANIFEST
        or item.get("annotations", {}).get("vnd.docker.reference.type") != "attestation-manifest"
        or item["annotations"].get("vnd.docker.reference.digest") != image["digest"]
        for item in siblings
    ):
        raise ValueError(f"Missing or unbound BuildKit attestations for {arch}")
    return image, siblings


def write_layout(layout, manifests):
    layout.mkdir(exist_ok=True, parents=True)
    (layout / "oci-layout").write_text('{"imageLayoutVersion":"1.0.0"}\n')
    (layout / "index.json").write_bytes(encode({"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests}))


def prepare(args):
    with tarfile.open(args.archive) as source:
        if any(not entry.isfile() and not entry.isdir() for entry in source.getmembers()):
            raise ValueError("OCI archive contains a non-file member")
        source.extractall(args.layout, filter="data")
    root = json.loads((args.layout / "index.json").read_bytes())["manifests"]
    descriptors = blob(args.layout, root[0], parse=True)["manifests"] if len(root) == 1 and root[0]["mediaType"] == INDEX else root
    image, attestations = native(descriptors, args.arch)
    manifest = blob(args.layout, image, parse=True)
    config = blob(args.layout, manifest["config"], parse=True)
    labels = config["config"]["Labels"]
    assert (config["os"], config["architecture"]) == ("linux", args.arch)
    assert labels["org.opencontainers.image.revision"] == args.source
    assert labels["io.github.peio42.packaging.revision"] == args.packaging
    for layer in manifest["layers"]:
        blob(args.layout, layer)
    predicates = set()
    for entry in attestations:
        attestation = blob(args.layout, entry, parse=True)
        blob(args.layout, attestation["config"])
        for layer in attestation["layers"]:
            predicate = blob(args.layout, layer, parse=True)
            assert any(subject["digest"].get("sha256") == image["digest"][7:] for subject in predicate["subject"])
            predicate_type = predicate["predicateType"]
            predicates.add(predicate_type)
            if args.attestation_dir:
                args.attestation_dir.mkdir(parents=True, exist_ok=True)
                name = "sbom" if predicate_type == "https://spdx.dev/Document" else "provenance"
                (args.attestation_dir / f"{name}-{layer['digest'][7:19]}.json").write_bytes(blob_path(args.layout, layer["digest"]).read_bytes())
    assert "https://spdx.dev/Document" in predicates and any("slsa.dev/provenance" in item for item in predicates)
    base_index = json.loads(args.base.read_bytes())
    base_digest, = [item["digest"] for item in base_index["manifests"]
                    if item.get("platform", {}).get("os") == "linux" and item["platform"]["architecture"] == args.arch]
    meta = {"source": args.source, "packaging": args.packaging, "architecture": args.arch, "descriptors": [image, *attestations],
            "config_digest": manifest["config"]["digest"], "diff_ids": config["rootfs"]["diff_ids"],
            "node_base_platform_digest": base_digest, "predicates": sorted(predicates)}
    args.metadata.write_text(json.dumps(meta, indent=2) + "\n")
    write_layout(args.runtime, [{**image, "annotations": {ANNOTATIONS: "qualified"}}])
    (args.runtime / "blobs").symlink_to(args.layout.resolve() / "blobs", target_is_directory=True)


def summarize(args):
    descriptors = []
    for arch in ARCHES:
        meta = json.loads((args.evidence / f"evidence-{arch}" / "platform.json").read_bytes())
        assert (meta["source"], meta["packaging"], meta["architecture"]) == (args.source, args.packaging, arch)
        image, attest = native(meta["descriptors"], arch)
        descriptors.extend([image, *sorted(attest, key=lambda item: item["digest"])])
    index = encode({"schemaVersion": 2, "mediaType": INDEX, "manifests": descriptors,
                    "annotations": {"org.opencontainers.image.revision": args.source,
                                    "io.github.peio42.packaging.revision": args.packaging}})
    if args.index:
        args.index.write_bytes(index)
    if args.layouts:
        index_digest = sha(index)
        destination = args.destination
        write_layout(destination, [{"mediaType": INDEX, "digest": index_digest, "size": len(index),
                                    "annotations": {ANNOTATIONS: "qualified"}}])
        blob_path(destination, index_digest).parent.mkdir(parents=True, exist_ok=True)
        blob_path(destination, index_digest).write_bytes(index)
        for arch in ARCHES:
            src = args.layouts / f"image-{arch}" / "layout"
            for file in (src / "blobs/sha256").iterdir():
                if not SHA.fullmatch(f"sha256:{file.name}") or not file.is_file():
                    raise ValueError("Unexpected OCI blob")
                target = blob_path(destination, f"sha256:{file.name}")
                if not target.exists():
                    os.link(file, target)
        for descriptor in descriptors:
            manifest = blob(destination, descriptor, parse=True)
            blob(destination, manifest["config"])
            for layer in manifest["layers"]:
                blob(destination, layer)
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
    combine = modes.add_parser("index")
    combine.add_argument("--evidence", type=Path, required=True)
    for name in ("index", "layouts", "destination"):
        combine.add_argument(f"--{name}", type=Path)
    args = parser.parse_args()
    if not REV.fullmatch(args.source) or not REV.fullmatch(args.packaging):
        parser.error("Expected full Git commit identities")
    if args.mode == "prepare":
        prepare(args)
    else:
        if bool(args.layouts) != bool(args.destination):
            parser.error("--layouts and --destination must be used together")
        summarize(args)


if __name__ == "__main__":
    main()
