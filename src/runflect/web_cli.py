"""Lazy entry point for the optional local web API."""


def main() -> None:
    try:
        from .web_api import main as run_api
    except ImportError:
        raise SystemExit("The local API requires the optional 'web' extra: pip install runflect-ai[web]") from None
    run_api()
