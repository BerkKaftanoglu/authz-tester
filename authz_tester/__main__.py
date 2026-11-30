"""`python -m authz_tester` komutunun giriş noktası; komutlar cli.py'de."""

from authz_tester.cli import app

if __name__ == "__main__":
    app(prog_name="authz-tester")
