# rich.markdown needs markdown-it-py, a dependency of a dependency.
import rich.markdown  # noqa: F401  # ty: ignore[import-not-found]
import termcolor  # noqa: F401  # ty: ignore[import-not-found]

print("RANGES_OK")
