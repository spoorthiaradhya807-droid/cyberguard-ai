"""Try a search against the ATT&CK index.

Usage:  python -m scripts.search_attack "clear windows event logs"
"""
import sys

from app.rag.runtime import get_attack_store


def main() -> None:
    store = get_attack_store()
    if store is None:
        print("Index not built. Run: python -m scripts.build_attack_index")
        sys.exit(1)
    query = " ".join(sys.argv[1:]) or "scheduled task persistence"
    print(f"backend: {store.backend}   query: {query!r}")
    for t in store.search(query, 5):
        print(f"  {t['id']:<11}{t['name']:<42}{', '.join(t['tactics']):<28}score {t['score']}")


if __name__ == "__main__":
    main()
