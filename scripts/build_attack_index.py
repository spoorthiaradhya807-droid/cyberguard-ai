"""Build the ATT&CK search index (ChromaDB) from the downloaded file.

Usage:  python -m scripts.build_attack_index
"""
import sys

from app.config import get_settings
from app.rag.attack_loader import AttackDataError, parse_bundle
from app.rag.store import AttackStore


def main() -> None:
    settings = get_settings()
    try:
        meta, techniques = parse_bundle(settings.attack_json_path)
    except AttackDataError as exc:
        print(f"PROBLEM: {exc}\nRun:  python -m scripts.download_attack")
        sys.exit(1)
    store = AttackStore.build(techniques, meta, settings.attack_index_dir)
    print(f"Indexed {len(store.techniques)} techniques from {meta['name']} v{meta['version']}.")
    print(f"Search backend in use: {store.backend}")
    if store.backend != "chromadb":
        print("Note: ChromaDB could not be used here, so the numpy fallback is active (same results).")
    for query in ("PowerShell encoded hidden command", "repeated failed logons password guessing"):
        top = store.search(query, 3)
        print(f"\n{query!r}:")
        for t in top:
            print(f"   {t['id']:<11}{t['name']:<40}score {t['score']}")


if __name__ == "__main__":
    main()
