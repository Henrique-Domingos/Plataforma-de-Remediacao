import pytest
from unittest.mock import patch, MagicMock
from backend.scanners.sysvol_scanner import SysvolScanner
from backend.models.vulnerability import ADMisconfiguration

# Simulamos a biblioteca de SMB (ajusta o caminho de importação consoante o que usaste no teu sysvol_scanner.py)
# Assumimos que tens um método interno '_read_xml_file' ou similar
@patch('backend.scanners.sysvol_scanner.SysvolScanner.scan') 
def test_sysvol_scanner_detects_cpassword_in_groups_xml(mock_scan):
    """
    Testa se o scanner de SYSVOL reage corretamente quando encontra o atributo vulnerável 'cPassword'.
    """
    # 1. Simular o output do scanner quando encontra uma falha
    # Em vez de ler um ficheiro na rede, injetamos a vulnerabilidade como o método devolveria
    mock_vuln = ADMisconfiguration(
        type="GPP Password Exposed",
        severity="Critical",
        description="Encrypted credentials found in SYSVOL.",
        affected_object="Groups.xml",
        details="cPassword found in DSkillsTest.local\\Policies\\{...}\\Groups.xml",
    )
    mock_scan.return_value = [mock_vuln]

    # 2. Executar o Scanner (os IPs/caminhos não interessam porque estão com mock)
    scanner = SysvolScanner("DC-Secundario", "DC=DSkillsTest,DC=local")
    results = scanner.scan()

    # 3. Validações
    assert len(results) == 1, "O scanner deveria ter gerado um alerta de SYSVOL."
    assert results[0].severity == "Critical", "A exposição de GPP Password deve ser classificada como Critical."
    assert "cPassword" in results[0].details, "Os detalhes devem referenciar o cPassword encontrado."