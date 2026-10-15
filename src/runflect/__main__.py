"""Support ``python -m runflect`` with the same behavior as the console script."""

from .cli import main

raise SystemExit(main())
