from dataclasses import dataclass, asdict
from pathlib import Path
from importlib.metadata import version
import json

@dataclass
class CKKSConfig:
    scheme: str = "CKKS"
    poly_modulus_degree: int = 8192
    coeff_mod_bit_sizes: tuple = (60, 40, 40, 60)
    global_scale_bits: int = 40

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
