"""OpenAPI dosyasından test edilecek işlemleri okur.

Tam bir OpenAPI kütüphanesi kullanmıyoruz; aracın ihtiyaç duyduğu alanları PyYAML ile okuyoruz.
"""

import re
from dataclasses import dataclass
from pathlib import Path

import yaml

HTTP_METHODS = ("get", "post", "put", "patch", "delete")
PATH_PARAM = re.compile(r"\{([^}]+)\}")


@dataclass(frozen=True)
class Operation:
    """OpenAPI'deki tek bir işlem, ör. GET /books/v1/{book_title}."""

    method: str
    path: str
    requires_auth: bool
    summary: str = ""

    @property
    def key(self) -> str:
        """Kural dosyasında işlemi tanımlayan anahtar, ör. "GET /books/v1/{book_title}"."""
        return f"{self.method} {self.path}"

    @property
    def path_params(self) -> list[str]:
        return PATH_PARAM.findall(self.path)


def load_operations(spec_path: Path) -> list[Operation]:
    """OpenAPI dosyasındaki bütün işlemleri dosyadaki sırayla döndürür."""
    # safe_load, YAML'ın Python nesnesi oluşturabilen özelliklerini kapatır; dışarıdan gelen dosyalar için doğru seçim.
    spec = yaml.safe_load(spec_path.read_text(encoding="utf-8"))
    global_security = spec.get("security", [])
    operations = []
    for path, path_item in (spec.get("paths") or {}).items():
        for method in HTTP_METHODS:
            if method not in path_item:
                continue
            details = path_item[method] or {}
            # İşlemde security yoksa dosya genelindeki geçerlidir. [{}] "giriş isteğe bağlı" demektir.
            security = details.get("security", global_security)
            operations.append(Operation(method.upper(), path, any(security), details.get("summary", "")))
    return operations
