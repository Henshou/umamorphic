import math
from types import SimpleNamespace

import pytest

from client import readings
from crypto import CryptoClient


@pytest.mark.parametrize(
    ("profile", "degree", "scale_bits"),
    [
        ("profile_A", 8192, 40),
        ("profile_B", 16384, 40),
    ],
)
def test_profile_to_config(profile, degree, scale_bits):
    config = readings.profile_to_config(profile)
    assert config.poly_modulus_degree == degree
    assert config.global_scale_bits == scale_bits
    assert isinstance(config.coeff_mod_bit_sizes, tuple)
    config.validate()


def test_scalar_and_metadata_readings(tmp_path):
    client = CryptoClient.create_account(
        tmp_path / "account",
        readings.profile_to_config("profile_A"),
        "reading",
    )
    scalar = readings.read_scalar(client, client.encrypt(12.345))
    assert scalar.raw == pytest.approx(12.345, abs=0.01)
    assert scalar.rounded == round(scalar.raw, 2)

    metadata = readings.read_metadata(
        client,
        client.encrypt_metadata(101, 2.5, 3),
    )
    assert metadata.reliable == [True, False, True]


def test_scalar_rounding_normalizes_negative_zero():
    client = SimpleNamespace(decrypt_scalar=lambda _: -0.001)

    scalar = readings.read_scalar(client, "ciphertext")

    assert scalar.rounded == 0.0
    assert math.copysign(1, scalar.rounded) == 1.0
