import json
import tempfile
import unittest
from decimal import Decimal
from pathlib import Path

from runflect.pricing import (
    MAX_CONFIG_BYTES,
    PricingConfigError,
    load_config,
    validate_config,
)


def config_document():
    return {
        "schema": "runflect-pricing/v1",
        "config_id": "offline-test-rates",
        "version": "v1",
        "currency": "USD",
        "rates": [{
            "provider": "fixture-provider",
            "model": "fixture-model",
            "input_per_million_tokens": "2.00",
            "output_per_million_tokens": "8.00",
        }],
    }


class PricingConfigTests(unittest.TestCase):
    def test_valid_config_prices_only_exact_provider_and_model(self):
        pricing = validate_config(config_document())
        self.assertEqual(pricing.config_id, "offline-test-rates")
        self.assertEqual(pricing.currency, "USD")
        self.assertEqual(
            pricing.cost("fixture-provider", "fixture-model", 125, 75),
            Decimal("0.00085"),
        )
        self.assertIsNone(pricing.cost("other-provider", "fixture-model", 125, 75))
        self.assertIsNone(pricing.cost("fixture-provider", "other-model", 125, 75))

    def test_config_is_strict_versioned_bounded_and_rejects_ambiguous_rates(self):
        document = config_document()
        for changed in (
            {**document, "schema": "runflect-pricing/v2"},
            {**document, "currency": "usd"},
            {**document, "extra": "unsupported"},
        ):
            with self.subTest(changed=changed), self.assertRaises(PricingConfigError):
                validate_config(changed)

        duplicate = config_document()
        duplicate["rates"].append(dict(duplicate["rates"][0]))
        with self.assertRaises(PricingConfigError):
            validate_config(duplicate)

        invalid_rate = config_document()
        invalid_rate["rates"][0]["input_per_million_tokens"] = 2.0
        with self.assertRaises(PricingConfigError):
            validate_config(invalid_rate)

        oversized = config_document()
        oversized["rates"][0]["model"] = "m" * MAX_CONFIG_BYTES
        with self.assertRaises(PricingConfigError):
            validate_config(oversized)

    def test_file_loader_bounds_size_and_rejects_duplicate_json_fields(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "pricing.json"
            path.write_text(json.dumps(config_document()), encoding="utf-8")
            self.assertEqual(load_config(path).version, "v1")
            path.write_text('{"schema":"runflect-pricing/v1","schema":"runflect-pricing/v1"}', encoding="utf-8")
            with self.assertRaises(PricingConfigError):
                load_config(path)
            path.write_bytes(b" " * (MAX_CONFIG_BYTES + 1))
            with self.assertRaises(PricingConfigError):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
