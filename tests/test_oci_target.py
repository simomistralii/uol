"""The OCI target (`uol build --target oci`): an image layout around a static executable.

The target is the Rust target linked by the local `rustc` into a static Linux
executable and packed as an OCI image layout (image-spec v1.1). Three things are
checked here. The layout is what the specification says: every blob is named by
its digest and has the size its descriptor gives, the media types are right,
the JSON is canonical, the config runs the executable, and the layer, read back
with Python's own `gzip` and `tarfile`, holds that executable alone. The image is
reproducible: the same program gives the same digests from another directory,
another path and another build, and a different `SOURCE_DATE_EPOCH` gives other
ones. And the executable in the layer, run, prints, writes to stderr and exits
as `uol run` does; when a Docker daemon is reachable it is also loaded and run
with no network (nothing is ever pulled), and skipped otherwise.

Skipped when there is no `rustc` on the machine.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import tarfile
import tempfile
import textwrap
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.environ.get("UOL_BIN") or os.path.join(ROOT, "target", "debug", "uol")
EXAMPLES = os.path.join(ROOT, "examples")
CODE = re.compile(r"UOL-[A-Z]+-\d{3}")

INDEX = "application/vnd.oci.image.index.v1+json"
MANIFEST = "application/vnd.oci.image.manifest.v1+json"
CONFIG = "application/vnd.oci.image.config.v1+json"
LAYER = "application/vnd.oci.image.layer.v1.tar+gzip"


def canonical(data: bytes) -> bool:
    value = json.loads(data)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode() == data


def env_without_epoch():
    env = dict(os.environ)
    env.pop("SOURCE_DATE_EPOCH", None)
    return env


def docker_daemon():
    """Whether a Docker daemon answers here. Nothing is pulled either way."""
    if shutil.which("docker") is None:
        return False
    try:
        info = subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                              text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return info.returncode == 0 and info.stdout.strip() != ""


class Layout:
    """An image layout on disk, read and checked against the image specification."""

    def __init__(self, test: unittest.TestCase, root: str):
        self.test = test
        self.root = root
        self.files = {}
        for directory, _, names in os.walk(root):
            for name in names:
                path = os.path.join(directory, name)
                with open(path, "rb") as handle:
                    self.files[os.path.relpath(path, root)] = handle.read()
        test.assertEqual(json.loads(self.files["oci-layout"]), {"imageLayoutVersion": "1.0.0"})
        self.index = self.json("index.json")
        test.assertEqual(self.index["schemaVersion"], 2)
        test.assertEqual(self.index["mediaType"], INDEX)
        test.assertEqual(len(self.index["manifests"]), 1)
        entry = self.index["manifests"][0]
        test.assertEqual(entry["mediaType"], MANIFEST)
        test.assertEqual(entry["platform"]["os"], "linux")
        test.assertEqual(entry["annotations"]["org.opencontainers.image.ref.name"], "latest")
        self.manifest_digest = entry["digest"]
        self.manifest = json.loads(self.blob(entry))
        test.assertEqual(self.manifest["schemaVersion"], 2)
        test.assertEqual(self.manifest["mediaType"], MANIFEST)
        test.assertEqual(self.manifest["config"]["mediaType"], CONFIG)
        self.config = json.loads(self.blob(self.manifest["config"]))
        test.assertEqual(len(self.manifest["layers"]), 1)
        test.assertEqual(self.manifest["layers"][0]["mediaType"], LAYER)
        self.layer_gz = self.blob(self.manifest["layers"][0])
        # every file is accounted for: three blobs, the index and the marker
        test.assertEqual(len(self.files), 5, sorted(self.files))

    def json(self, name):
        data = self.files[name]
        self.test.assertTrue(canonical(data), "%s is not canonical JSON" % name)
        return json.loads(data)

    def blob(self, descriptor):
        algorithm, hexdigest = descriptor["digest"].split(":")
        self.test.assertEqual(algorithm, "sha256")
        data = self.files[os.path.join("blobs", "sha256", hexdigest)]
        self.test.assertEqual(hashlib.sha256(data).hexdigest(), hexdigest, "a blob is named by its digest")
        self.test.assertEqual(len(data), descriptor["size"], "a descriptor gives the blob's size")
        if descriptor["mediaType"] != LAYER:
            self.test.assertTrue(canonical(data), "%s is not canonical JSON" % descriptor["mediaType"])
        return data

    def layer(self):
        """The layer's tar, decompressed by Python's gzip, and the executable in it."""
        raw = gzip.decompress(self.layer_gz)
        self.test.assertEqual(self.config["rootfs"], {"type": "layers",
                                                      "diff_ids": ["sha256:" + hashlib.sha256(raw).hexdigest()]})
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            members = archive.getmembers()
            self.test.assertEqual([m.name for m in members], ["uol-program"])
            member = members[0]
            self.test.assertTrue(member.isfile())
            self.test.assertEqual(member.mode, 0o755)
            self.test.assertEqual((member.uid, member.gid, member.uname, member.gname), (0, 0, "", ""))
            executable = archive.extractfile(member).read()
        return raw, member, executable


@unittest.skipUnless(os.path.exists(BIN), "build first: cargo build")
@unittest.skipUnless(shutil.which("rustc"), "no rustc on this machine")
class OciTarget(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def write(self, name, body):
        path = os.path.join(self.dir, name + ".uol")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("mode audit\n" + body + "\n")
        return path

    def build(self, source, out, env=None, cwd=ROOT):
        return subprocess.run([BIN, "build", source, "--target", "oci", "--out", out], capture_output=True,
                              text=True, cwd=cwd, timeout=300, env=env or env_without_epoch())

    def image(self, source, name, env=None):
        out = os.path.join(self.dir, name + ".oci")
        built = self.build(source, out, env=env)
        self.assertEqual(built.returncode, 0, built.stderr)
        return Layout(self, out)

    def run_extracted(self, layout, name):
        _, _, executable = layout.layer()
        path = os.path.join(self.dir, name + ".bin")
        with open(path, "wb") as handle:
            handle.write(executable)
        os.chmod(path, 0o755)
        return subprocess.run([path], capture_output=True, timeout=180)

    def agrees(self, name, body):
        source = self.write(name, body)
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, cwd=ROOT, timeout=120)
        ran = self.run_extracted(self.image(source, name), name)
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr),
                         (interpreted.returncode, interpreted.stdout, interpreted.stderr), name)
        return interpreted

    def test_the_layout_is_an_oci_image_whose_config_runs_the_executable(self):
        source = self.write("layout", 'print("hello from an image")')
        layout = self.image(source, "layout")
        raw, member, executable = layout.layer()
        self.assertEqual(member.mtime, 0)
        self.assertEqual(executable[:4], b"\x7fELF")
        config = layout.config
        self.assertEqual(config["os"], "linux")
        self.assertIn(config["architecture"], ("amd64", "arm64"))
        self.assertEqual(config["config"]["Entrypoint"], ["/uol-program"])
        self.assertEqual(config["config"]["User"], "65534:65534")
        self.assertEqual(config["created"], "1970-01-01T00:00:00Z")
        annotations = layout.manifest["annotations"]
        with open(source, "rb") as handle:
            self.assertEqual(annotations["io.github.simomistralii.uol.program.sha256"],
                             hashlib.sha256(handle.read()).hexdigest())
        version = subprocess.run([BIN, "version"], capture_output=True, text=True).stdout
        self.assertIn(annotations["io.github.simomistralii.uol.version"], version)
        rustc = subprocess.run(["rustc", "-V"], capture_output=True, text=True).stdout.strip()
        self.assertEqual(annotations["io.github.simomistralii.uol.rustc"], rustc)
        self.assertEqual(config["config"]["Labels"], {k: v for k, v in annotations.items()
                                                      if k.startswith("io.github.")})
        # no path of this machine is in any JSON of the image
        for name in ("index.json",):
            self.assertNotIn(self.dir.encode(), layout.files[name])
        for data in layout.files.values():
            self.assertNotIn(self.dir.encode(), data)
            self.assertNotIn(ROOT.encode(), data)
        # gzip: the header has no time and no name, and Python reads it back whole
        self.assertEqual(layout.layer_gz[3], 0)
        self.assertEqual(layout.layer_gz[4:8], b"\0\0\0\0")
        self.assertEqual(gzip.decompress(layout.layer_gz), raw)

    def test_the_executable_is_static_and_runs_with_nothing_else_beside_it(self):
        source = self.write("static", 'print("alone")')
        layout = self.image(source, "static")
        _, _, executable = layout.layer()
        # no PT_INTERP: the ELF needs no dynamic loader
        phoff = int.from_bytes(executable[32:40], "little")
        size = int.from_bytes(executable[54:56], "little")
        count = int.from_bytes(executable[56:58], "little")
        kinds = [int.from_bytes(executable[phoff + i * size:phoff + i * size + 4], "little") for i in range(count)]
        self.assertNotIn(3, kinds, "the executable asks for a dynamic loader")
        if os.geteuid() != 0 or shutil.which("chroot") is None:
            self.skipTest("an empty root needs root and chroot")
        root = os.path.join(self.dir, "rootfs")
        os.makedirs(root)
        with tarfile.open(fileobj=io.BytesIO(gzip.decompress(layout.layer_gz)), mode="r:") as archive:
            archive.extractall(root, filter="data")
        self.assertEqual(os.listdir(root), ["uol-program"])
        ran = subprocess.run(["chroot", "--userspec=65534:65534", root, "/uol-program"], capture_output=True,
                             timeout=120)
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr), (0, b"alone\n", b""))

    def test_the_same_program_gives_the_same_digests(self):
        source = self.write("same", "let total = 0\nfor x in range(10) do\n  total = total + x\nend\nprint(total)")
        first = self.image(source, "first")
        # another copy, at another path, built from another directory
        elsewhere = os.path.join(self.dir, "elsewhere")
        os.makedirs(elsewhere)
        copy = os.path.join(elsewhere, "renamed.uol")
        shutil.copy(source, copy)
        out = os.path.join(elsewhere, "second.oci")
        # and with another temporary directory, where rustc's build happens
        scratch = os.path.join(self.dir, "scratch")
        os.makedirs(scratch)
        env = env_without_epoch()
        env["TMPDIR"] = scratch
        built = self.build(copy, out, env=env, cwd=elsewhere)
        self.assertEqual(os.listdir(scratch), [], "the build directory is removed")
        self.assertEqual(built.returncode, 0, built.stderr)
        second = Layout(self, out)
        self.assertEqual(first.files, second.files)
        self.assertEqual(first.manifest_digest, second.manifest_digest)
        self.assertIn(first.manifest_digest, built.stderr)
        # SOURCE_DATE_EPOCH sets every time, and so other digests
        env = env_without_epoch()
        env["SOURCE_DATE_EPOCH"] = "1700000000"
        dated = self.image(source, "dated", env=env)
        again = self.image(source, "dated_again", env=env)
        self.assertEqual(dated.files, again.files)
        self.assertNotEqual(dated.manifest_digest, first.manifest_digest)
        self.assertEqual(dated.config["created"], "2023-11-14T22:13:20Z")
        self.assertEqual(dated.layer()[1].mtime, 1700000000)
        self.assertEqual(dated.layer()[2], first.layer()[2], "the executable does not depend on the time")

    def test_the_tar_form_holds_the_same_layout(self):
        source = self.write("tarred", 'print("in a tar")')
        layout = self.image(source, "dir")
        out = os.path.join(self.dir, "image.tar")
        built = self.build(source, out)
        self.assertEqual(built.returncode, 0, built.stderr)
        with tarfile.open(out, mode="r:") as archive:
            names = archive.getnames()
            self.assertEqual(names, sorted(names))
            files = {m.name: archive.extractfile(m).read() for m in archive.getmembers() if m.isfile()}
            for member in archive.getmembers():
                self.assertEqual((member.uid, member.gid, member.mtime), (0, 0, 0))
        docker = json.loads(files.pop("manifest.json"))
        self.assertEqual(files, layout.files)
        config = layout.manifest["config"]["digest"].split(":")[1]
        layer = layout.manifest["layers"][0]["digest"].split(":")[1]
        self.assertEqual(docker, [{"Config": "blobs/sha256/" + config, "Layers": ["blobs/sha256/" + layer],
                                   "RepoTags": ["uol-program:latest"]}])
        second = os.path.join(self.dir, "again.tar")
        self.assertEqual(self.build(source, second).returncode, 0)
        with open(out, "rb") as one, open(second, "rb") as two:
            self.assertEqual(one.read(), two.read())

    def test_every_example_the_rust_target_compiles_runs_the_same_from_the_image(self):
        compiled = 0
        sources = [os.path.join(EXAMPLES, n) for n in sorted(os.listdir(EXAMPLES)) if n.endswith(".uol")]
        refused_dir = os.path.join(EXAMPLES, "refused")
        sources += [os.path.join(refused_dir, n) for n in sorted(os.listdir(refused_dir)) if n.endswith(".uol")]
        for source in sources:
            name = os.path.basename(source)[:-4].replace(".", "_")
            rust = subprocess.run([BIN, "build", source, "--target", "rust"], capture_output=True, text=True,
                                  cwd=ROOT, timeout=120)
            out = os.path.join(self.dir, name + ".oci")
            built = self.build(source, out)
            if rust.returncode != 0:
                self.assertNotEqual(built.returncode, 0, "%s: OCI builds what Rust refuses" % name)
                self.assertEqual(CODE.findall(built.stderr)[:1], CODE.findall(rust.stderr)[:1],
                                 "%s: another code than Rust's" % name)
                continue
            self.assertEqual(built.returncode, 0, "%s: %s" % (name, built.stderr))
            compiled += 1
            ran = self.run_extracted(Layout(self, out), name)
            interpreted = subprocess.run([BIN, "run", source], capture_output=True, cwd=ROOT, timeout=120)
            self.assertEqual((ran.returncode, ran.stdout, ran.stderr),
                             (interpreted.returncode, interpreted.stdout, interpreted.stderr), name)
        self.assertGreaterEqual(compiled, 5, "the examples with no chain compile")

    def test_the_image_computes_what_the_interpreter_computes(self):
        self.agrees("compute", textwrap.dedent("""\
            fn fib(n: int) -> int
              if n < 2 then
                return n
              end
              return fib(n - 1) + fib(n - 2)
            end
            print(fib(20))
            print(0.1 + 0.2)
            print("é😀 " + str(len("é😀")))
            fn deep(n: int) -> int
              if n == 0 then
                return 0
              end
              return 1 + deep(n - 1)
            end
            print(deep(999))"""))
        refused = self.agrees("refused", 'print("before")\nlet x = int("zz")')
        self.assertEqual(refused.returncode, 1)
        self.assertIn(b"UOL-RUN-010", refused.stderr)
        self.agrees("overflow", "let big = 9223372036854775807\nprint(big + 1)")

    def test_what_the_target_refuses_and_why(self):
        node = self.write("node", 'node n = rpc("http://127.0.0.1:8545")\nprint(1)')
        built = self.build(node, os.path.join(self.dir, "node.oci"))
        rust = subprocess.run([BIN, "build", node, "--target", "rust"], capture_output=True, text=True)
        self.assertNotEqual(built.returncode, 0)
        self.assertTrue(CODE.findall(rust.stderr), rust.stderr)
        self.assertEqual(CODE.findall(built.stderr)[:1], CODE.findall(rust.stderr)[:1])
        plain = self.write("plain", "print(1)")
        missing = subprocess.run([BIN, "build", plain, "--target", "oci"], capture_output=True, text=True)
        self.assertIn("UOL-CODEGEN-014", missing.stderr)
        exports = subprocess.run([BIN, "build", plain, "--target", "oci", "--exports", "--out",
                                  os.path.join(self.dir, "x.oci")], capture_output=True, text=True)
        self.assertIn("UOL-BIND-006", exports.stderr)
        # no rustc on PATH
        empty = os.path.join(self.dir, "empty-path")
        os.makedirs(empty)
        env = env_without_epoch()
        env["PATH"] = empty
        no_rustc = self.build(plain, os.path.join(self.dir, "none.oci"), env=env)
        self.assertNotEqual(no_rustc.returncode, 0)
        self.assertIn("UOL-CODEGEN-038", no_rustc.stderr)
        self.assertIn("rustc", no_rustc.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.dir, "none.oci")))
        # a directory that already holds something is not written over
        full = os.path.join(self.dir, "full")
        os.makedirs(full)
        with open(os.path.join(full, "keep.txt"), "w") as handle:
            handle.write("mine")
        occupied = self.build(plain, full)
        self.assertIn("UOL-CODEGEN-038", occupied.stderr)
        self.assertEqual(os.listdir(full), ["keep.txt"])
        # a SOURCE_DATE_EPOCH that is not a time
        env = env_without_epoch()
        env["SOURCE_DATE_EPOCH"] = "yesterday"
        dated = self.build(plain, os.path.join(self.dir, "dated.oci"), env=env)
        self.assertIn("UOL-CODEGEN-038", dated.stderr)
        self.assertIn("SOURCE_DATE_EPOCH", dated.stderr)

    @unittest.skipUnless(docker_daemon(), "no Docker daemon reachable here")
    def test_docker_loads_the_image_and_runs_it_with_no_network(self):
        source = self.write("docker", 'print("from docker")\nprint(6 * 7)\nlet x = int("no")')
        out = os.path.join(self.dir, "docker.tar")
        built = self.build(source, out)
        self.assertEqual(built.returncode, 0, built.stderr)
        loaded = subprocess.run(["docker", "load", "--input", out], capture_output=True, text=True, timeout=300)
        self.assertEqual(loaded.returncode, 0, loaded.stderr)
        self.assertIn("uol-program:latest", loaded.stdout)
        try:
            ran = subprocess.run(["docker", "run", "--rm", "--pull", "never", "--network", "none",
                                  "uol-program:latest"], capture_output=True, timeout=300)
        finally:
            subprocess.run(["docker", "rmi", "--force", "uol-program:latest"], capture_output=True, timeout=120)
        interpreted = subprocess.run([BIN, "run", source], capture_output=True, cwd=ROOT, timeout=120)
        self.assertEqual((ran.returncode, ran.stdout, ran.stderr),
                         (interpreted.returncode, interpreted.stdout, interpreted.stderr))


if __name__ == "__main__":
    unittest.main()
