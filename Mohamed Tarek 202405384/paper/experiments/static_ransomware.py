"""How many ransomware files in the static test set reach the respond threshold, scored exactly as the
server scores them (1 - P(benign), through its own inference host).

Streams X.npy out of test.npz row by row, so the 2.8 GB matrix is never held in memory.
   python static_ransomware.py      -> results/static_ransomware.json
"""

import json
import sys
import zipfile
from pathlib import Path

import numpy as np

from revenant_backend.config import Settings
from revenant_backend.inference_host import InferenceHost

HERE = Path(__file__).resolve().parent
ARTIFACTS = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parents[2] / "ml" / "artifacts"


def main() -> None:
    settings = Settings(_env_file=None)
    host = InferenceHost(ARTIFACTS)
    archive = zipfile.ZipFile(ARTIFACTS / "static" / "test.npz")
    with archive.open("y.npy") as f:
        y = np.load(f)
    card = json.loads((ARTIFACTS / "static" / "model_card.json").read_text())
    ransomware = card.get("classes", ["benign", "malware", "ransomware"]).index("ransomware")
    wanted = set(np.flatnonzero(y == ransomware).tolist())
    scores = []
    with archive.open("X.npy") as f:
        version = np.lib.format.read_magic(f)
        read_header = np.lib.format.read_array_header_1_0 if version == (1, 0) else np.lib.format.read_array_header_2_0
        shape, fortran, dtype = read_header(f)
        assert not fortran and shape[0] == len(y), (shape, fortran)
        row_bytes = int(np.prod(shape[1:])) * dtype.itemsize
        chunk = 2048
        for start in range(0, shape[0], chunk):
            n = min(chunk, shape[0] - start)
            block = np.frombuffer(f.read(n * row_bytes), dtype=dtype).reshape(n, *shape[1:])
            for i in range(n):
                if start + i in wanted:
                    scores.append(host.classify("static", block[i])["score"])
    scores = np.asarray(scores)
    out = {
        "ransomware_files": int(len(scores)),
        "respond_threshold": settings.respond_threshold,
        "alert_threshold": settings.alert_threshold,
        "at_or_above_respond": int((scores >= settings.respond_threshold).sum()),
        "at_or_above_alert": int((scores >= settings.alert_threshold).sum()),
        "below_alert": int((scores < settings.alert_threshold).sum()),
    }
    (HERE / "results" / "static_ransomware.json").write_text(json.dumps(out, indent=1))
    print(out)


if __name__ == "__main__":
    main()
