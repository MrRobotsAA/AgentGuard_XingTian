"""Provision the supplied Win64 YARA binding, isolated interpreter and VALHALLA source, offline."""

from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile
import argparse
import json

ROOT = Path(__file__).resolve().parents[1]
HOME = ROOT / ".agentguard" / "aiyara"
DIST = "aiyara-0.2.0-windows-x64"
DIST_HASH = "1d9fab94c2b558ae4a020a3f1bc866a6cf160edf42e55feda3e263d55bf7879b"
FEED_HASH = "1fc62217e736dbce42491cd753d49a37a0aa4c34f32b4c5f06b5b0909a69a123"
FILES = (
    "python.exe",
    "python3.dll",
    "python313.dll",
    "python313.zip",
    "vcruntime140.dll",
    "vcruntime140_1.dll",
    "libcrypto-3.dll",
    "_hashlib.pyd",
    "_bz2.pyd",
    "_lzma.pyd",
    "yara.pyd",
    "LICENSE.txt",
)


def checked(z, name, digest, limit):
    if z.getinfo(name).file_size > limit:
        raise ValueError("AIYara 文件超出大小限制")
    raw = z.read(name)
    if sha256(raw).hexdigest() != digest:
        raise ValueError("AIYara 文件与此版本校验值不符")
    return raw


def install(path, samples=None):
    path = path.resolve(strict=True)
    if samples is not None:
        samples = samples.resolve(strict=True)
        if (
            not samples.is_dir()
            or samples == samples.parent
            or samples.drive.startswith("\\\\")
        ):
            raise ValueError("请选择本地样本子目录")
    with ZipFile(path) as source:
        dist = checked(source, "AIYara/dist/" + DIST + ".zip", DIST_HASH, 32 << 20)
        checked(source, "AIYara/.local/active.yar", FEED_HASH, 8 << 20)
    with ZipFile(BytesIO(dist)) as z:
        files = {f: z.read(f"{DIST}/runtime/{f}") for f in FILES}
        files["vendor_rules.py"] = z.read(f"{DIST}/aiyara/rules.py")
        files["YARA-LICENSE.txt"] = z.read(f"{DIST}/docs/YARA-LICENSE.txt")
    files["python313._pth"] = b"python313.zip\r\n.\r\n"
    HOME.mkdir(parents=True, exist_ok=True)
    for name, content in files.items():
        dest = HOME / name
        if dest.is_symlink() or dest.resolve().parent != HOME.resolve():
            raise ValueError("目录中存在不安全的链接")
        if not dest.exists() or dest.read_bytes() != content:
            dest.write_bytes(content)
    (HOME.parent / "scan-settings.json").write_text(
        json.dumps({"archive": str(path), "samples": str(samples or "")}),
        encoding="utf-8",
    )
    print("AIYara Win64 runtime ready. VALHALLA SHA-256:", FEED_HASH)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "archive", type=Path, nargs="?", default=ROOT.parent / "AIYara.zip"
    )
    parser.add_argument("--samples", type=Path)
    args = parser.parse_args()
    install(args.archive, args.samples)
