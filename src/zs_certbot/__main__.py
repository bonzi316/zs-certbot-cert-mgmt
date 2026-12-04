"""Allow running the package via `python -m zs_certbot`."""

from zs_certbot.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
