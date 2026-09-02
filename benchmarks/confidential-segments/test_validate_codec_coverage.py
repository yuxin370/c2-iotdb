import base64
from decimal import Decimal
import json
import unittest

from validate_codec_coverage import decode_single_numeric_result, normalized_modes


class ValidateCodecCoverageTest(unittest.TestCase):
    def test_decodes_complete_single_numeric_result(self) -> None:
        preview = {"complete": True, "columns": [{"label": "count"}], "rows": [["250"]]}
        encoded = base64.b64encode(json.dumps(preview).encode()).decode()
        self.assertEqual(Decimal(250), decode_single_numeric_result(encoded))

    def test_normalizes_encoding_and_mode(self) -> None:
        record = {
            "operator_modes": [
                {"operatorType": "Aggregation", "encoding": "ts_2diff", "mode": "direct"}
            ]
        }
        self.assertEqual(
            {("Aggregation", "TS_2DIFF", "DIRECT")}, normalized_modes(record)
        )


if __name__ == "__main__":
    unittest.main()
