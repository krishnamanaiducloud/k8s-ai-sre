"""Make a clean Docker context for the two official Linux release archives (Python 3.14+)."""
import hashlib
from pathlib import Path
import sys
import tarfile

PINS = {
    "amd64": "af4d3fd9162092b20626fcf1c28903d45fffe4b32a58a10343121467122a802d",
    "arm64": "9be76f2e6c315b9d60b4a4bdcf6620e91bb742ab238f0daffb71a4c8e110aaaa",
}
LICENSE_SHA = "5934ed2ce0d15154bcdb9c85203210abac0da4314af34081e36df4599f90b226"


def prepare(source: Path, dest: Path) -> None:
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ValueError("Use a new empty output directory")
    license_file = (source / "OLLAMA_LICENSE").read_bytes()
    if hashlib.sha256(license_file).hexdigest() != LICENSE_SHA:
        raise ValueError("Wrong Ollama license")
    (dest / "OLLAMA_LICENSE").write_bytes(license_file)
    for arch, expected in PINS.items():
        with (source / f"ollama-linux-{arch}.tar.zst").open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                raise ValueError(f"Wrong Ollama 0.40.26 archive for {arch}")
            stream.seek(0)
            with tarfile.open(fileobj=stream, mode="r|zst") as archive:
                for member in archive:
                    path = Path(member.name)
                    if path.parts[:2] != ("lib", "ollama") and path != Path("bin/ollama"):
                        raise ValueError(f"Unexpected archive path {path}")
                    if path.parts[2:3] == ("vulkan",):
                        continue
                    gpu = path.parts[2:3] in (("cuda_v12",), ("cuda_v13",))
                    if gpu:
                        member.name = str(path.relative_to("lib/ollama"))
                    target = dest / arch / ("gpu" if gpu else "cpu")
                    archive.extract(member, target, filter="data")
        for path in (dest / arch).rglob("*"):
            if path.is_dir() and not path.is_symlink():
                path.chmod(0o755)
        for required in ("cpu/bin/ollama", "cpu/lib/ollama/llama-server",
                         "gpu/cuda_v12/libggml-cuda.so", "gpu/cuda_v13/libggml-cuda.so"):
            if not (dest / arch / required).is_file():
                raise ValueError(f"Missing {required} for {arch}")


if __name__ == "__main__":
    prepare(Path(sys.argv[1]), Path(sys.argv[2]))
