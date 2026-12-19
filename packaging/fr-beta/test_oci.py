"""OCI binding controls run the public validator with Python optimization enabled."""
import gzip
import json
from pathlib import Path
import subprocess
import sys
import tarfile
import tempfile
import unittest

from oci import (
    ANNOTATIONS, ATTESTATION, EMPTY_CONFIG, IMAGE_CONFIG, INDEX, INTOTO, MANIFEST, PREDICATE,
    REF_DIGEST, REF_TYPE, SBOM, blob_path, encode, sha, write_layout,
)

SOURCE = "1" * 40
PACKAGING = "2" * 40
SLSA = "https://slsa.dev/provenance/v1"
UNRELATED = "sha256:" + "f" * 64
CLI = Path(__file__).with_name("oci.py")


def store(layout, value, media):
    data = value if isinstance(value, bytes) else encode(value)
    descriptor = {"digest": sha(data), "mediaType": media, "size": len(data)}
    path = blob_path(layout, descriptor["digest"])
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return descriptor


class OciTest(unittest.TestCase):
    def setUp(self):
        workspace = tempfile.TemporaryDirectory()
        self.addCleanup(workspace.cleanup)
        self.root = Path(workspace.name)
        write_layout(self.root / "base", [
            {"digest": UNRELATED, "platform": {"os": "linux", "architecture": arch}}
            for arch in ("amd64", "arm64")
        ])
        self.base = self.root / "base/index.json"

    def run_cli(self, *args):
        return subprocess.run((sys.executable, "-OB", CLI, "--source", SOURCE, "--packaging", PACKAGING, *args),
                              text=True, capture_output=True, check=False)

    def archive(self, arch, *, subject="empty", storage="oci", descriptor_mismatch=False, target_mismatch=False,
                annotation_mismatch=False, sbom=True, corrupt_layer=False, malformed_statement=False, bad_label=False,
                invalid_attestation_type=False):
        layout = self.root / f"original-{arch}"
        archive = self.root / f"{arch}.tar"
        tar_data = arch.encode()
        layer = store(layout, gzip.compress(tar_data, mtime=0), "application/vnd.oci.image.layer.v1.tar+gzip")
        config = store(layout, {"os": "linux", "architecture": arch, "rootfs": {"type": "layers", "diff_ids": [sha(tar_data)]},
                                "config": {"Labels": {"org.opencontainers.image.revision": PACKAGING if bad_label else SOURCE,
                                                      "io.github.peio42.packaging.revision": PACKAGING}}}, IMAGE_CONFIG)
        image = store(layout, {"schemaVersion": 2, "mediaType": MANIFEST, "config": config, "layers": [layer]}, MANIFEST)
        statements = []
        targets = {"manifest": image["digest"], "config": config["digest"], "layer": layer["digest"], "unrelated": UNRELATED, "malformed": "sha256:abc"}

        def reference(kind, name="_"):
            return {"name": name, "digest": {"sha256": targets[kind][7:]}}

        for predicate in ([SBOM] if sbom else []) + [SLSA]:
            subjects = [] if subject == "empty" else [
                reference("manifest"),
                reference("unrelated", "https://private.invalid/path?secret=fixture-secret"),
            ] if subject == "mixed" else [reference(subject)]
            statement = {"_type": "https://in-toto.io/Statement/v1", "predicateType": predicate,
                         "predicate": {"fixture": "private-payload-canary"}}
            if not malformed_statement:
                statement["subject"] = subjects
            descriptor = store(layout, statement, INTOTO)
            statements.append({**descriptor, "annotations": {PREDICATE: SLSA if annotation_mismatch else predicate}})

        att_config = store(layout, {} if storage == "oci" else {"architecture": "unknown"},
                           EMPTY_CONFIG if storage == "oci" else IMAGE_CONFIG)
        attestation = {"schemaVersion": 2, "mediaType": MANIFEST, "config": att_config, "layers": statements}
        if storage == "oci":
            if not invalid_attestation_type:
                attestation["artifactType"] = ATTESTATION
            attestation["subject"] = {**image, "size": image["size"] + 1} if target_mismatch else image
        attestation_descriptor = store(layout, attestation, MANIFEST)
        manifests = [
            {**image, "platform": {"os": "linux", "architecture": arch}},
            {**attestation_descriptor, "platform": {"os": "unknown", "architecture": "unknown"},
             "annotations": {REF_TYPE: "attestation-manifest", REF_DIGEST: UNRELATED if descriptor_mismatch else image["digest"]}},
        ]
        # Model BuildKit's archive wrapper around the actual platform index.
        wrapped = store(layout, {"schemaVersion": 2, "mediaType": INDEX, "manifests": manifests}, INDEX)
        write_layout(layout, [wrapped])
        if corrupt_layer:
            blob_path(layout, layer["digest"]).write_bytes(b"corrupt")
        with tarfile.open(archive, "w") as tar:
            for file in ("index.json", "oci-layout", "blobs"):
                tar.add(layout / file, arcname=file)
        return archive, manifests, config["digest"]

    def prepare(self, arch, archive, *, publication=False):
        lane = self.root / (f"image-{arch}" if publication else f"qualification-{arch}")
        lane.mkdir()
        return self.run_cli("prepare", "--arch", arch, "--archive", archive, "--base", self.base,
                            "--layout", lane / "layout", "--runtime", lane / "runtime",
                            "--metadata", lane / "platform.json", "--diagnostics", lane / "diagnostics.jsonl",
                            "--attestation-dir", lane / "attestations")

    def test_buildkit_untagged_oci_empty_subject_has_exact_manifest_binding(self):
        archive, manifests, config_digest = self.archive("amd64")
        result = self.prepare("amd64", archive)
        self.assertEqual(result.returncode, 0, result.stderr)
        lane = self.root / "qualification-amd64"
        metadata = json.loads((lane / "platform.json").read_bytes())
        self.assertEqual(metadata["descriptors"], manifests)
        self.assertEqual(metadata["config_digest"], config_digest)
        self.assertEqual(metadata["predicates"], sorted([SBOM, SLSA]))
        self.assertEqual(len(list((lane / "attestations").glob("*.json"))), 2)
        for diagnostic in map(json.loads, (lane / "diagnostics.jsonl").read_text().splitlines()):
            self.assertEqual(diagnostic["statement_subjects"], [])
            self.assertEqual(diagnostic["image_manifest_digest"], manifests[0]["digest"])
            self.assertEqual(diagnostic["image_config_digest"], config_digest)
            self.assertTrue(diagnostic["attestation_manifest_subject"]["matches_image_descriptor"])
        self.assertNotIn("private-payload-canary", result.stderr)

    def test_named_legacy_manifest_subject_is_valid(self):
        archive, _, _ = self.archive("amd64", storage="legacy", subject="manifest")
        result = self.prepare("amd64", archive)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_contained_configuration_and_layer_are_valid_subjects(self):
        for arch, kind in (("amd64", "config"), ("arm64", "layer")):
            with self.subTest(kind=kind):
                archive, _, _ = self.archive(arch, subject=kind)
                result = self.prepare(arch, archive)
                self.assertEqual(result.returncode, 0, result.stderr)

    def assert_rejected(self, message, **options):
        archive, _, _ = self.archive("amd64", **options)
        result = self.prepare("amd64", archive)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(message, result.stderr)
        self.assertFalse((self.root / "qualification-amd64/platform.json").exists())
        return result

    def test_unbound_descriptor_is_rejected(self):
        self.assert_rejected("unbound BuildKit attestation descriptor", descriptor_mismatch=True)

    def test_mismatching_oci_target_even_with_correct_statement_digest(self):
        self.assert_rejected("OCI attestation manifest subject does not match", target_mismatch=True, subject="manifest")

    def test_legacy_empty_subject_is_rejected(self):
        self.assert_rejected("requires an exact OCI attestation manifest subject", storage="legacy")

    def test_oci_manifest_without_artifact_type_is_rejected(self):
        self.assert_rejected("Unsupported attestation manifest storage", invalid_attestation_type=True)

    def test_unrelated_subject_is_rejected_even_with_oci_binding(self):
        self.assert_rejected("outside the verified image manifest", subject="unrelated")

    def test_matching_subject_does_not_hide_unrelated_subject_or_log_its_name(self):
        result = self.assert_rejected("outside the verified image manifest", subject="mixed")
        self.assertNotIn("fixture-secret", result.stderr)
        self.assertNotIn("private-payload-canary", result.stderr)
        self.assertIn("<redacted>", result.stderr)
        self.assertIn(UNRELATED, result.stderr)

    def test_missing_subject_is_rejected(self):
        self.assert_rejected("Missing or malformed in-toto subject list", malformed_statement=True)

    def test_malformed_subject_digest_is_rejected(self):
        self.assert_rejected("Malformed in-toto subject digest", subject="malformed")

    def test_mismatching_predicate_annotation_is_rejected(self):
        self.assert_rejected("Predicate layer annotation disagrees", annotation_mismatch=True)

    def test_missing_required_predicate_is_rejected(self):
        self.assert_rejected("Required SPDX SBOM or SLSA provenance is missing", sbom=False)

    def test_corrupt_layer_is_rejected(self):
        self.assert_rejected("Digest or size mismatch", corrupt_layer=True)

    def test_wrong_config_revision_is_rejected(self):
        self.assert_rejected("Image config revision labels mismatch", bad_label=True)

    def index_fixture(self):
        for arch in ("amd64", "arm64"):
            archive, manifests, _ = self.archive(arch)
            result = self.prepare(arch, archive)
            self.assertEqual(result.returncode, 0, result.stderr)
            publication = self.prepare(arch, archive, publication=True)
            self.assertEqual(publication.returncode, 0, publication.stderr)
            evidence = self.root / f"evidence-{arch}"
            evidence.mkdir()
            metadata = (self.root / f"qualification-{arch}/platform.json").read_bytes()
            self.assertEqual(metadata, (self.root / f"image-{arch}/platform.json").read_bytes())
            (evidence / "platform.json").write_bytes(metadata)
            yield from manifests

    def test_combined_publication_preserves_exact_qualified_index(self):
        expected = list(self.index_fixture())
        raw = self.root / "qualified-index.json"
        result = self.run_cli("index", "--evidence", self.root, "--index", raw)
        self.assertEqual(result.returncode, 0, result.stderr)
        combined = self.root / "combined"
        published = self.run_cli("index", "--evidence", self.root, "--layouts", self.root, "--destination", combined)
        self.assertEqual(published.returncode, 0, published.stderr)
        self.assertEqual(result.stdout, published.stdout)
        data = raw.read_bytes()
        self.assertEqual(json.loads(data)["manifests"], expected)
        reference, = json.loads((combined / "index.json").read_bytes())["manifests"]
        self.assertEqual(reference["annotations"], {ANNOTATIONS: "qualified"})
        self.assertEqual(reference["digest"], sha(data))
        self.assertEqual(blob_path(combined, reference["digest"]).read_bytes(), data)
        for item in expected:
            self.assertEqual(sha(blob_path(combined, item["digest"]).read_bytes()), item["digest"])

    def test_publication_revalidates_present_blobs_against_qualification_metadata(self):
        list(self.index_fixture())
        path = self.root / "evidence-arm64/platform.json"
        meta = json.loads(path.read_bytes())
        meta["config_digest"] = UNRELATED
        path.write_text(json.dumps(meta))
        result = self.run_cli("index", "--evidence", self.root, "--layouts", self.root, "--destination", self.root / "combined")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Qualified image metadata changed for arm64", result.stderr)


if __name__ == "__main__":
    unittest.main()
