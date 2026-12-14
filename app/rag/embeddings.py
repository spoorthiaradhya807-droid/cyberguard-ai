"""A small, local text embedder: hashed TF-IDF over words and word pairs.

No model download, no API call, no compiled libraries, and the same text always gives the
same vector. It matches on shared vocabulary (good for ATT&CK, where names like 'PowerShell'
or 'Scheduled Task' matter), but it does not understand synonyms the way a neural embedder would.
"""
import math
import re
import zlib

import numpy as np

STOPWORDS = {
    "a", "an", "the", "and", "or", "of", "to", "in", "on", "for", "is", "are", "was", "were", "be",
    "by", "with", "as", "at", "it", "its", "this", "that", "these", "those", "from", "can", "may",
    "such", "which", "their", "they", "also", "into", "has", "have", "been", "than", "other",
    "use", "used", "using", "adversary", "adversaries", "attacker", "attackers",
}
TOKEN = re.compile(r"[a-z0-9]+")


def stem(word: str) -> str:
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 4 and word.endswith(("sses", "xes", "ches", "shes")):
        return word[:-2]
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    if len(word) > 5 and word.endswith("ing"):
        return word[:-3]
    if len(word) > 4 and word.endswith("ed"):
        return word[:-2]
    return word


def tokenize(text: str) -> list[str]:
    words = [stem(w) for w in TOKEN.findall(text.lower()) if len(w) > 1 and w not in STOPWORDS]
    return words + [f"{a}_{b}" for a, b in zip(words, words[1:])]


def _bucket(token: str, dims: int) -> int:
    return zlib.crc32(token.encode("utf-8")) % dims  # crc32 is stable across runs (hash() is not)


class HashedTfidf:
    def __init__(self, dims: int = 4096) -> None:
        self.dims = dims
        self.idf = np.ones(dims)

    def fit(self, docs: list[str]) -> "HashedTfidf":
        df = np.zeros(self.dims)
        for doc in docs:
            df[list({_bucket(t, self.dims) for t in tokenize(doc)})] += 1
        self.idf = np.log((1 + len(docs)) / (1 + df)) + 1.0
        return self

    def transform_one(self, text: str) -> np.ndarray:
        vec = np.zeros(self.dims)
        for token in tokenize(text):
            vec[_bucket(token, self.dims)] += 1.0
        nz = vec > 0
        vec[nz] = (1.0 + np.log(vec[nz])) * self.idf[nz]
        norm = math.sqrt(float((vec**2).sum()))
        return vec / norm if norm else vec

    def transform(self, texts: list[str]) -> np.ndarray:
        return np.vstack([self.transform_one(t) for t in texts]) if texts else np.zeros((0, self.dims))

    def to_dict(self) -> dict:
        return {"dims": self.dims, "idf": [float(x) for x in self.idf]}

    @classmethod
    def from_dict(cls, data: dict) -> "HashedTfidf":
        obj = cls(int(data["dims"]))
        obj.idf = np.array(data["idf"], dtype=float)
        return obj
