"""Lazy entry point for the optional local web API."""


def main() -> None:
    try:
        from .web_api import main as run_api
    except ImportError:
        raise SystemExit("The local API needs its optional web dependencies. From a source checkout run: python -m pip install -e \".[web]\".") from None
    run_api()
    
if __name__ == "__main__":
    raise SystemExit(main())
