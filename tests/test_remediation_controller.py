import pytest
import os
from unittest.mock import MagicMock, patch
from backend.controllers.remediation_controller import RemediationController

# -------------------------------------------------------------------
# FIXTURES
# -------------------------------------------------------------------

@pytest.fixture
def controller():
    # Mock do BackupManager para evitar criar pastas reais de backup durante os testes
    with patch('backend.controllers.remediation_controller.BackupManager') as mock_bm:
        mock_bm.return_value.backup_root = "mock_backups"
        yield RemediationController()

@pytest.fixture
def mock_finding():
    return {
        "id": "VULN-001",
        "type": "AS-REP Roasting (No Pre-Auth)",
        "severity": "High",
        "detected_on": "DC-Secundario.DSkillsTest.local"
    }

# -------------------------------------------------------------------
# TESTES DE UNIDADE
# -------------------------------------------------------------------

def test_remediate_without_approval(controller):
    """Garante que a remediação falha se o utilizador não aprovar explicitamente."""
    success, msg = controller.remediate("any_id", user_approved=False)
    assert success is False
    assert "did not aprove" in msg

@patch('backend.controllers.remediation_controller.get_finding_by_id')
def test_remediate_finding_not_found(mock_get_finding, controller):
    """Testa o comportamento quando o ID enviado pelo frontend não existe no relatório JSON."""
    mock_get_finding.return_value = None
    success, msg = controller.remediate("invalid_id", user_approved=True)
    assert success is False
    assert "Couldn't find" in msg

@patch('backend.controllers.remediation_controller.get_finding_by_id')
def test_remediate_unknown_vulnerability_type(mock_get_finding, controller, mock_finding):
    """Verifica se o sistema lida corretamente com tipos de vulnerabilidade não mapeados."""
    mock_finding["type"] = "Vulnerabilidade Alienigena"
    mock_get_finding.return_value = mock_finding
    
    success, msg = controller.remediate("VULN-001", user_approved=True)
    assert success is False
    assert "Can't solve this vulnerability" in msg

@patch('backend.controllers.remediation_controller.get_finding_by_id')
@patch('backend.remediation.uac_remediator.UACRemediator.fix')
def test_remediate_successful_path(mock_fix, mock_get_finding, controller, mock_finding):
    """Testa o fluxo de sucesso total: aprovado -> encontrado -> remediador chamado -> sucesso."""
    mock_get_finding.return_value = mock_finding
    mock_fix.return_value = (True, "UAC fixed successfully")

    success, output = controller.remediate("VULN-001", user_approved=True)
    
    assert success is True
    assert "successfully" in output
    mock_fix.assert_called_once()

def test_get_latest_backup_logic(controller):
    """Valida se o controlador consegue filtrar e ordenar os ficheiros de backup corretamente."""
    finding_id = "VULN_123"
    
    # Mock de ficheiros na pasta de backup (com timestamps diferentes)
    mock_files = [
        "20260416_100000_VULN_123_backup.json",
        "20260416_110000_VULN_123_backup.json", # Este é o mais recente
        "20260416_090000_OUTRA_VULN_backup.json"
    ]

    with patch('os.path.exists', return_value=True), \
         patch('os.listdir', return_value=mock_files):
        
        latest = controller._get_latest_backup_for_finding(finding_id)
        
        assert latest == "20260416_110000_VULN_123_backup.json"
        assert "OUTRA_VULN" not in latest

@patch('backend.controllers.remediation_controller.get_finding_by_id')
def test_rollback_no_backup_found(mock_get_finding, controller, mock_finding):
    """Garante que o rollback falha graciosamente se não houver ficheiro de backup."""
    mock_get_finding.return_value = mock_finding
    
    with patch.object(controller, '_get_latest_backup_for_finding', return_value=None):
        success, msg = controller.rollback("VULN-001")
        assert success is False
        assert "No backup file found" in msg

@patch('backend.controllers.remediation_controller.get_finding_by_id')
@patch('backend.remediation.uac_remediator.UACRemediator.rollback')
def test_rollback_successful_path(mock_rollback, mock_get_finding, controller, mock_finding):
    """Testa o fluxo de rollback bem sucedido."""
    mock_get_finding.return_value = mock_finding
    mock_rollback.return_value = (True, "Rollback done")
    
    with patch.object(controller, '_get_latest_backup_for_finding', return_value="some_backup.json"):
        success, output = controller.rollback("VULN-001")
        
        assert success is True
        assert "Rollback done" in output
        mock_rollback.assert_called_once()