from dataclasses import dataclass, asdict
from pathlib import Path
from importlib.metadata import version
import json


FORMAT_VERSION = 1


@dataclass
class CKKSConfig:
    scheme: str = "CKKS"
    poly_modulus_degree: int = 8192
    coeff_mod_bit_sizes: tuple = (60, 40, 40, 60)
    global_scale_bits: int = 40

    format_version: int = FORMAT_VERSION
    library: str = "TenSEAL"
    library_version: str = "0.3.16"

    @property
    def global_scale(self):
        return 2 ** self.global_scale_bits

    def validate(self):
        if self.scheme != "CKKS":
            raise ValueError("Only CKKS scheme is supported.")

        n = self.poly_modulus_degree

        if n < 4096 or (n & (n - 1)) != 0:
            raise ValueError(
                "poly_modulus_degree must be a power of two >= 4096."
            )

        if len(self.coeff_mod_bit_sizes) < 3:
            raise ValueError(
                "At least three coefficient modulus primes are required."
            )

        if any(
            not isinstance(x, int) or x <= 0
            for x in self.coeff_mod_bit_sizes
        ):
            raise ValueError("Invalid coefficient modulus bit sizes.")

        if not isinstance(self.global_scale_bits, int):
            raise ValueError("global_scale_bits must be an integer.")

        if self.global_scale_bits <= 0:
            raise ValueError("global_scale_bits must be positive.")

        if any(
            self.global_scale_bits > bits
            for bits in self.coeff_mod_bit_sizes[1:-1]
        ):
            raise ValueError(
                "Global scale bits must not exceed the middle "
                "coefficient modulus bit sizes."
            )

        if self.format_version != FORMAT_VERSION:
            raise ValueError("Unsupported configuration format version.")

        installed_version = version("tenseal")

        if installed_version != self.library_version:
            raise RuntimeError(
                f"Configuration requires TenSEAL {self.library_version}, "
                f"but installed version is {installed_version}."
            )

    def to_dict(self):
        data = asdict(self)
        data["coeff_mod_bit_sizes"] = list(
            self.coeff_mod_bit_sizes
        )
        return data

    def save(self, path):
        self.validate()

        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)

        path.write_text(
            json.dumps(self.to_dict(), indent=4),
            encoding="utf-8"
        )

    @classmethod
    def load(cls, path):
        path = Path(path)

        data = json.loads(
            path.read_text(encoding="utf-8")
        )

        data["coeff_mod_bit_sizes"] = tuple(
            data["coeff_mod_bit_sizes"]
        )

        config = cls(**data)
        config.validate()

        return config
