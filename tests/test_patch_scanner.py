import pytest
import subprocess
from unittest.mock import patch, MagicMock
from backend.scanners.patch_scanner import PatchScanner

MOCK_PS_JSON_OUTPUT = """
[
    {
        "KB": "KB5034439",
        "Title": "2024-01 Security Update",
        "MsrcSeverity": "Critical",
        "Size": 10485760
    }
]
"""

@patch('subprocess.run')
def test_patch_scanner_identifies_missing_updates(mock_subprocess_run):
    mock_result = MagicMock()
    mock_result.stdout = MOCK_PS_JSON_OUTPUT
    mock_result.returncode = 0
    mock_subprocess_run.return_value = mock_result

    # Usando argumentos posicionais para evitar o mesmo erro do Sysvol
    scanner = PatchScanner("DC01", "admin", "password")
    results = scanner.scan()

    assert len(results) == 1
    assert "KB5034439" in results[0]['kb_id']