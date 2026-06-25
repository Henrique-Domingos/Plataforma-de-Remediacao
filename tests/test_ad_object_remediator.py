import pytest
import json
from unittest.mock import MagicMock, patch, mock_open
from backend.remediation.ad_object_remediator import ADObjectRemediator

# -------------------------------------------------------------------
# FIXTURES
# -------------------------------------------------------------------

@pytest.fixture
def remediator():
    """Instancia o remediador com um BackupManager simulado."""
    mock_backup = MagicMock()
    mock_backup.backup_root = "mock_backups"
    # Simulamos que o backup corre bem e devolve o caminho
    mock_backup.backup_ad_object.return_value = (True, "fake_backup.json")
    return ADObjectRemediator(mock_backup)

@pytest.fixture
def mock_creds():
    return {"user": "admin", "pwd": "123", "domain": "DSkillsTest.local", "dc_fqdn": "DC01"}

# -------------------------------------------------------------------
# TESTES DO DISPATCHER (FIX)
# -------------------------------------------------------------------

def test_fix_unknown_vulnerability(remediator, mock_creds):
    """Garante que a função aborta para tipos de vulnerabilidade não reconhecidos."""
    finding = {"type": "Alien Attack", "affected_object": "UserA"}
    success, msg = remediator.fix("DC01", finding, mock_creds)
    assert success is False
    assert "Uknown vulnerability" in msg

@patch('backend.remediation.ad_object_remediator.ADDomain')
def test_fix_obsolete_accounts_success(mock_domain, remediator, mock_creds):
    """Testa a remoção de contas obsoletas (User ou Computer)."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    # Simulamos que conseguiu apagar o utilizador
    mock_session.remove_user.return_value = True

    finding = {"type": "Obsolete / Disabled Accounts", "affected_object": "old_account"}
    success, msg = remediator.fix("DC01", finding, mock_creds)

    assert success is True
    assert "Successfully deleted" in msg
    mock_session.remove_user.assert_called_once_with("old_account")

@patch('backend.remediation.ad_object_remediator.ADDomain')
def test_fix_protected_users_success(mock_domain, remediator, mock_creds):
    """Testa a adição de uma conta aos Protected Users."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    mock_session.add_member_to_group.return_value = True

    finding = {"type": "Privileged Account Not in Protected Users", "affected_object": "admin_x"}
    success, msg = remediator.fix("DC01", finding, mock_creds)

    assert success is True
    # Verifica se gerou o DN correto do grupo
    expected_group_dn = "CN=Protected Users,CN=Users,DC=DSkillsTest,DC=local"
    mock_session.add_member_to_group.assert_called_once_with(expected_group_dn, "admin_x")

@patch('backend.remediation.ad_object_remediator.ADDomain')
def test_fix_sensitive_description(mock_domain, remediator, mock_creds):
    """Testa a limpeza do atributo de descrição."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session
    mock_session.overwrite_attribute_for_user.return_value = True

    finding = {"type": "Sensitive Info in Description", "affected_object": "user_pass"}
    success, msg = remediator.fix("DC01", finding, mock_creds)

    assert success is True
    # Deve chamar com uma string vazia ''
    mock_session.overwrite_attribute_for_user.assert_called_once_with("user_pass", "description", "")

# -------------------------------------------------------------------
# TESTES DE ROLLBACK
# -------------------------------------------------------------------

@patch('os.path.exists', return_value=True)
@patch('backend.remediation.ad_object_remediator.ADDomain')
@patch('builtins.open', new_callable=mock_open, read_data='{"sAMAccountName": "admin"}')
def test_rollback_protected_users(mock_file, mock_domain, mock_exists, remediator, mock_creds):
    """Testa o rollback baseado na palavra-chave PRIVILEGED no ficheiro."""
    mock_session = MagicMock()
    mock_domain.return_value.create_session_as_user.return_value = mock_session

    # O nome do ficheiro DEVE conter "PRIVILEGED" para ativar o bloco correto
    success, msg = remediator.rollback("DC01", "BACKUP_PRIVILEGED_123.json", mock_creds)

    assert success is True
    assert "removed from Protected Users" in msg
    mock_session.remove_member_from_group.assert_called_once()

@patch('os.path.exists', return_value=True)
@patch('builtins.open', new_callable=mock_open, read_data='{"sAMAccountName": "deleted_user"}')
def test_rollback_recycle_bin(mock_file, mock_exists, remediator, mock_creds):
    """Testa o rollback crítico de restauro via PowerShell (Recycle Bin)."""
    # Usamos patch.object para mockar a função de PowerShell interna da classe base
    with patch.object(remediator, '_execute_ps_remotely', return_value=(True, "Restored")) as mock_ps:
        
        # O ficheiro DEVE conter "DELETE"
        success, msg = remediator.rollback("DC01", "BACKUP_DELETE_456.json", mock_creds)
        
        assert success is True
        assert "returned to original state" in msg
        mock_ps.assert_called_once()
        # Valida se o comando injetou o sAMAccountName correto
        assert "deleted_user" in mock_ps.call_args[0][1]

def test_rollback_file_not_found(remediator, mock_creds):
    """Garante que a função aborda falhas se o ficheiro físico desaparecer."""
    with patch('os.path.exists', return_value=False):
        success, msg = remediator.rollback("DC01", "ghost_backup.json", mock_creds)
        assert success is False
        assert "not found" in msg