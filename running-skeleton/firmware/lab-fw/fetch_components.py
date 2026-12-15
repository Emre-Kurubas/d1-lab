"""Fetch the old library versions the lab firmware is built with, into components/<name>/src/.

Versions and SHA-256 sums are pinned: a download that does not match stops the build. Only the
listed source files are taken from each archive, by file name, so an archive cannot write
anywhere else. The sources are not kept in Git (components/*/src/ is ignored).
"""
import fnmatch
import hashlib
import io
import sys
import tarfile
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent

# component: (url, sha256, folder inside the archive, file patterns)
LIBS = {
    "zlib": ("https://zlib.net/fossils/zlib-1.2.12.tar.gz",
             "91844808532e5ce316b3c010929493c0244f3d37593afd6de04f71821d5136d9",
             "zlib-1.2.12/", ["*.c", "*.h"]),
    "cjson": ("https://github.com/DaveGamble/cJSON/archive/refs/tags/v1.7.10.tar.gz",
              "cc544fdd065f3dd19113f1d5ba5f61d696e0f810f291f4b585d1dec361b0188e",
              "cJSON-1.7.10/", ["cJSON.c", "cJSON.h"]),
    "expat": ("https://github.com/libexpat/libexpat/releases/download/R_2_4_3/expat-2.4.3.tar.gz",
              "70612344a2723cc7cae06644f5d3d58e054d5be3e9d6695d3505c8d3e9a4be4b",
              "expat-2.4.3/lib/", ["*.c", "*.h"]),
}


def fetch(name: str, url: str, sha256: str, folder: str, patterns: list[str]) -> None:
    src = HERE / "components" / name / "src"
    stamp = src / ".sha256"
    if stamp.is_file() and stamp.read_text().strip() == sha256:
        print(f"{name}: already fetched")
        return
    with urllib.request.urlopen(url, timeout=120) as resp:
        data = resp.read()
    got = hashlib.sha256(data).hexdigest()
    if got != sha256:
        sys.exit(f"{name}: SHA-256 mismatch for {url}\n  expected {sha256}\n  got      {got}")
    src.mkdir(parents=True, exist_ok=True)
    n = 0
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        for member in tar.getmembers():
            rest = member.name[len(folder):] if member.name.startswith(folder) else None
            # only regular files directly inside the folder, matched by name
            if member.isfile() and rest and "/" not in rest and any(fnmatch.fnmatch(rest, p) for p in patterns):
                (src / rest).write_bytes(tar.extractfile(member).read())
                n += 1
    stamp.write_text(sha256 + "\n")
    print(f"{name}: {n} files from {url}")


if __name__ == "__main__":
    for lib, spec in LIBS.items():
        fetch(lib, *spec)
