import pytest
import os
from unittest.mock import patch, MagicMock, mock_open
from backend.remediation.acl_remediator import ACLRemediator

@pytest.fixture
def remediator():
    # 1. O construtor do BaseRemediator apenas recebe o Backup Manager
    mock_backup_mgr = MagicMock()
    mock_backup_mgr.backup_root = "/fake/path"
    
    # Inicializar o remediador com o mock
    rem = ACLRemediator(mock_backup_mgr)
    
    # Cortar a execução real de PowerShell
    rem._execute_ps_remotely = MagicMock()
    return rem

# Mock de credenciais no formato Dicionário (como o _execute_ps_remotely exige)
FAKE_CREDS = {'user': 'admin', 'pwd': 'password', 'domain': 'DSkillsTest.local'}

def test_fix_success_removes_dcsync(remediator):
    """Testa se o script de remediação é invocado corretamente."""
    finding_data = {
        'id': 'VULN-123',
        'type': 'DCSync Rights Detected',
        'affected_object': 'shaine.rhonda (shaine.rhonda)'
    }
    remediator._execute_ps_remotely.return_value = (True, "Success: Removed permissions successfully.")
    
    success, output = remediator.fix("DC01", finding_data, FAKE_CREDS)
    
    assert success is True
    assert "Success" in output
    # Garante que fez o backup antes de alterar a ACL
    remediator.backup_mgr.backup_winrm_config.assert_called_once()

@patch('os.path.exists')
def test_rollback_success_valid_sddl(mock_exists, remediator):
    """Testa o rollback quando o backup SDDL é válido."""
    mock_exists.return_value = True
    remediator._execute_ps_remotely.return_value = (True, "Success: Domain ACL successfully restored.")
    
    # Simular o ficheiro de backup a devolver uma string SDDL válida (começa com O:)
    with patch('builtins.open', mock_open(read_data="O:BAG:BAD:PAI(A;;...")):
        success, output = remediator.rollback("DC01", "fake_backup.json", FAKE_CREDS)
        
    assert success is True
    assert "restored" in output

@patch('os.path.exists')
def test_rollback_file_not_found(mock_exists, remediator):
    """Testa o rollback abortando se o ficheiro não existir."""
    mock_exists.return_value = False
    
    success, output = remediator.rollback("DC01", "missing.json", FAKE_CREDS)
    
    assert success is False
    assert "not found" in output

@patch('os.path.exists')
def test_rollback_invalid_sddl(mock_exists, remediator):
    """Testa o rollback abortando se o ficheiro estiver corrompido."""
    mock_exists.return_value = True
    
    # Ficheiro não começa por 'O:' (formato SDDL padrão)
    with patch('builtins.open', mock_open(read_data="INVALID_JSON_OR_TEXT")):
        success, output = remediator.rollback("DC01", "bad_data.json", FAKE_CREDS)
        
    assert success is False
    assert "valid SDDL" in output