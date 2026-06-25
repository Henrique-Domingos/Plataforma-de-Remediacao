import pytest
import json
from unittest.mock import MagicMock, patch, mock_open
from backend.remediation.uac_remediator import UACRemediator

# -------------------------------------------------------------------
# FIXTURES
# -------------------------------------------------------------------

@pytest.fixture
def remediator():
    """Instancia o UACRemediator com um BackupManager falso."""
    mock_backup = MagicMock()
    mock_backup.backup_root = "mock_backups"
    mock_backup.backup_ad_object.return_value = (True, "fake_backup.json")
    return UACRemediator(mock_backup)

@pytest.fixture
def mock_creds():
    return {"user": "admin", "pwd": "123", "domain": "DSkillsTest.local", "dc_fqdn": "DC01"}

# -------------------------------------------------------------------
# TESTES DO MÉTODO FIX()
# -------------------------------------------------------------------

def test_fix_unknown_vulnerability(remediator, mock_creds):
    """Garante que a função recusa alterar o UAC se não conhecer a vulnerabilidade."""
    finding = {"type": "Hacking the Matrix", "affected_object": "UserA"}
    success, msg = remediator.fix("DC01", finding, mock_creds)
    assert success is False
    assert "Uknown misconfiguration" in msg

@patch('backend.remediation.uac_remediator.ADDomain')
def test_fix_object_not_found(mock_domain, remediator, mock_creds):
    """Testa o comportamento se o utilizador já não existir no AD no momento da remediação."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    
    # O _find_object vai tentar procurar utilizador e computador, simulamos falha em ambos
    mock_session.find_user_by_sam_name.return_value = None
    mock_session.find_computer_by_sam_name.return_value = None

    finding = {"type": "AS-REP Roasting (No Pre-Auth)", "affected_object": "ghost_user"}
    success, msg = remediator.fix("DC01", finding, mock_creds)
    
    assert success is False
    assert "not found" in msg

@patch('backend.remediation.uac_remediator.ADDomain')
def test_fix_disable_bit_user(mock_domain, remediator, mock_creds):
    """Testa a operação matemática de REMOVER um bit do UAC num User normal."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    
    # Simulamos um utilizador com UAC 4194816 (Normal Account 512 + DONT_REQ_PREAUTH 4194304)
    # A tua função suporta listas ou inteiros, testamos lista (comportamento normal do ldap3)
    mock_session.find_user_by_sam_name.return_value = {'userAccountControl': [4194816]}
    mock_session.overwrite_attribute_for_user.return_value = True

    finding = {"type": "AS-REP Roasting (No Pre-Auth)", "affected_object": "vulnerable_user"}
    success, msg = remediator.fix("DC01", finding, mock_creds)

    assert success is True
    # O novo UAC esperado é 512.
    mock_session.overwrite_attribute_for_user.assert_called_once_with("vulnerable_user", "userAccountControl", "512")
    assert "changed from 4194816 to 512" in msg or "changed to 512" in msg

@patch('backend.remediation.uac_remediator.ADDomain')
def test_fix_enable_bit_computer(mock_domain, remediator, mock_creds):
    """Testa a operação de ADICIONAR um bit ao UAC num Computador ($)."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    
    # Simulamos uma máquina (UAC 4096).
    mock_session.find_computer_by_sam_name.return_value = {'userAccountControl': 4096}
    mock_session.overwrite_attribute_for_computer.return_value = True

    # Usamos o enable action
    finding = {"type": "Privileged Account Allowed for Delegation", "affected_object": "DC02$"}
    success, msg = remediator.fix("DC01", finding, mock_creds)

    assert success is True
    # 4096 (Machine) + 1048576 (NOT_DELEGATED) = 1052672
    mock_session.overwrite_attribute_for_computer.assert_called_once_with("DC02$", "userAccountControl", "1052672")

@patch('backend.remediation.uac_remediator.ADDomain')
def test_fix_already_satisfied(mock_domain, remediator, mock_creds):
    """Garante que a remediação não envia operações LDAP inúteis se o UAC já estiver correto."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    
    # Conta Normal (512). Queremos ativar inatividade, que exige somar 2. 
    # Simulamos que a conta já tem o 2 (514 = Normal + Disabled).
    mock_session.find_user_by_sam_name.return_value = {'userAccountControl': 514}

    finding = {"type": "Inactive Users (>90 days)", "affected_object": "old_user"}
    success, msg = remediator.fix("DC01", finding, mock_creds)

    assert success is True
    assert "already satisfies" in msg
    mock_session.overwrite_attribute_for_user.assert_not_called()

# -------------------------------------------------------------------
# TESTES DO MÉTODO ROLLBACK()
# -------------------------------------------------------------------

def test_rollback_file_not_found(remediator, mock_creds):
    """Testa falha caso o ficheiro físico de backup tenha sido apagado."""
    with patch('os.path.exists', return_value=False):
        success, msg = remediator.rollback("DC01", "missing_uac.json", mock_creds)
        assert success is False
        assert "not found" in msg

@patch('os.path.exists', return_value=True)
@patch('builtins.open', new_callable=mock_open, read_data='{"sAMAccountName": "admin"}')
def test_rollback_missing_uac_data(mock_file, mock_exists, remediator, mock_creds):
    """Testa se rejeita ficheiros JSON inválidos/incompletos (sem userAccountControl)."""
    success, msg = remediator.rollback("DC01", "bad_backup.json", mock_creds)
    assert success is False
    assert "not completed" in msg

@patch('os.path.exists', return_value=True)
@patch('backend.remediation.uac_remediator.ADDomain')
@patch('builtins.open', new_callable=mock_open, read_data='{"sAMAccountName": "admin", "userAccountControl": "[\'512\']"}')
def test_rollback_success(mock_file, mock_domain, mock_exists, remediator, mock_creds):
    """Testa a extração, limpeza (strip) e aplicação do UAC original via Rollback."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    
    # O _find_object vai tentar achar, devolvemos is_comp=False (User)
    mock_session.find_user_by_sam_name.return_value = {'userAccountControl': 514}
    mock_session.overwrite_attribute_for_user.return_value = True

    success, msg = remediator.rollback("DC01", "valid_uac_backup.json", mock_creds)

    assert success is True
    assert "Rollback was successfull" in msg
    # O UAC deve ser convertido de "['512']" para "512" devido ao strip() no teu código
    mock_session.overwrite_attribute_for_user.assert_called_once_with("admin", "userAccountControl", "512")