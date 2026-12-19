"""Small OCI layout controls for the digest-preserving publication path."""
import gzip
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from oci import INDEX, MANIFEST, blob_path, encode, native, sha, summarize, write_layout

SOURCE = "1" * 40
PACKAGING = "2" * 40


def store(layout, value, media):
    data = value if isinstance(value, bytes) else encode(value)
    descriptor = {"digest": sha(data), "mediaType": media, "size": len(data)}
    path = blob_path(layout, descriptor["digest"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return descriptor


class IndexTest(unittest.TestCase):
    def test_index_reuses_every_native_and_attestation_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            originals = []
            for arch in ("amd64", "arm64"):
                layout = path / f"image-{arch}" / "layout"
                config = store(layout, {"architecture": arch}, "application/vnd.oci.image.config.v1+json")
                layer = store(layout, gzip.compress(arch.encode(), mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip")
                manifest = store(layout, {"schemaVersion": 2, "mediaType": MANIFEST, "config": config, "layers": [layer]}, MANIFEST)
                image = {**manifest, "platform": {"os": "linux", "architecture": arch}}
                attestation = {**store(layout, {"schemaVersion": 2, "mediaType": MANIFEST, "config": config, "layers": [layer],
                                                "annotations": {"test": "attestation"}}, MANIFEST),
                               "platform": {"os": "unknown", "architecture": "unknown"},
                               "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                                               "vnd.docker.reference.digest": image["digest"]}}
                evidence = path / f"evidence-{arch}"
                evidence.mkdir()
                (evidence / "platform.json").write_text(json.dumps({"source": SOURCE, "packaging": PACKAGING,
                    "architecture": arch, "descriptors": [attestation, image]}))
                write_layout(layout, [image, attestation])
                originals.extend([image, attestation])

            combined = path / "combined"
            raw_index = path / "index.json"
            args = SimpleNamespace(evidence=path, layouts=path, destination=combined, index=raw_index,
                                   source=SOURCE, packaging=PACKAGING)
            summarize(args)
            data = raw_index.read_bytes()
            self.assertEqual(json.loads(data)["manifests"], originals)
            reference, = json.loads((combined / "index.json").read_bytes())["manifests"]
            self.assertEqual(reference["mediaType"], INDEX)
            self.assertEqual(reference["digest"], sha(data))
            self.assertEqual(blob_path(combined, reference["digest"]).read_bytes(), data)
            for item in originals:
                self.assertEqual(sha(blob_path(combined, item["digest"]).read_bytes()), item["digest"])

    def test_index_rejects_an_attestation_for_a_different_image(self):
        image = {"digest": "sha256:" + "1" * 64, "platform": {"os": "linux", "architecture": "amd64"}}
        evidence = {"mediaType": MANIFEST, "annotations": {"vnd.docker.reference.type": "attestation-manifest",
                    "vnd.docker.reference.digest": "sha256:" + "2" * 64}}
        with self.assertRaises(ValueError):
            native([image, evidence], "amd64")


if __name__ == "__main__":
    unittest.main()
