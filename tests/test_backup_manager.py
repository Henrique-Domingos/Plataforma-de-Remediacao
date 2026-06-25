import pytest
import os
import json
import subprocess
from unittest.mock import MagicMock, patch, mock_open
from backend.remediation.backup_manager import BackupManager

@pytest.fixture
def backup_mgr():
    """Instancia o BackupManager mockando a criação de pastas."""
    with patch("os.makedirs"):
        return BackupManager()

@pytest.fixture
def mock_creds():
    return {
        'user': 'ldapuser',
        'pwd': 'SecretPassword123',
        'domain': 'DSkillsTest.local'
    }

# --- Testes de Lógica Interna ---

def test_generate_path(backup_mgr):
    """Garante que o nome do ficheiro é seguro e ignora separadores de pasta."""
    finding_id = "VULN:123/ABC\\XYZ"
    full_path = backup_mgr._generate_path("TEST", finding_id)
    
    # Extraímos apenas o nome do ficheiro (limpa o C:\...\results\backups\)
    filename = os.path.basename(full_path)
    
    assert ":" not in filename
    assert "/" not in filename
    assert "\\" not in filename
    assert "VULN_123_ABC_XYZ" in filename
# --- Testes de Backup de Objetos AD (LDAP) ---

@patch("backend.remediation.backup_manager.ADDomain")
def test_backup_ad_object_success(mock_ad_domain, backup_mgr, mock_creds):
    """Simula um backup bem sucedido de um utilizador do AD."""
    # Configurar Mocks da biblioteca ms_active_directory
    mock_session = MagicMock()
    mock_domain_inst = mock_ad_domain.return_value
    mock_domain_inst.create_session_as_user.return_value = mock_session
    
    # Simular objeto encontrado
    mock_user = {"sAMAccountName": "hdomingos", "userAccountControl": "512"}
    mock_session.find_user_by_sam_name.return_value = mock_user

    m = mock_open()
    with patch("builtins.open", m):
        success, path = backup_mgr.backup_ad_object("hdomingos", "ID1", mock_creds)

    assert success is True
    assert "AD_OBJ_hdomingos" in path
    m().write.assert_called() # Garante que tentou escrever o JSON

@patch("backend.remediation.backup_manager.ADDomain")
def test_backup_ad_object_not_found(mock_ad_domain, backup_mgr, mock_creds):
    """Garante que reporta erro quando o objeto não existe no AD."""
    mock_session = MagicMock()
    mock_ad_domain.return_value.create_session_as_user.return_value = mock_session
    
    # Simular que nada foi encontrado (User e Computer)
    mock_session.find_user_by_sam_name.return_value = None
    mock_session.find_computer_by_sam_name.return_value = None

    success, msg = backup_mgr.backup_ad_object("ghost_user", "ID1", mock_creds)
    
    assert success is False
    assert msg == "Object not found"

# --- Testes de Backup WinRM (PowerShell) ---

@patch("subprocess.run")
def test_backup_winrm_config_success(mock_sub, backup_mgr, mock_creds):
    """Testa a captura de configuração de Registry via PowerShell."""
    # Simular output de sucesso do PowerShell
    mock_sub.return_value = MagicMock(
        returncode=0, 
        stdout='{"LmCompatibilityLevel": 3}', 
        stderr=''
    )

    m = mock_open()
    with patch("builtins.open", m):
        success, path = backup_mgr.backup_winrm_config(
            "DC01", "Registry_NTLM", "ID2", mock_creds
        )

    assert success is True
    assert "WINRM_Registry_NTLM" in path
    mock_sub.assert_called_once()
    # Verifica se o PowerShell foi invocado
    assert "powershell" in mock_sub.call_args[0][0]

@patch("subprocess.run")
def test_backup_winrm_config_timeout(mock_sub, backup_mgr, mock_creds):
    """Testa a resiliência quando o WinRM demora demasiado tempo (Timeout)."""
    mock_sub.side_effect = subprocess.TimeoutExpired(cmd="powershell", timeout=45)

    success, msg = backup_mgr.backup_winrm_config(
        "DC01", "Spooler", "ID3", mock_creds
    )

    assert success is False
    # O erro deve ser capturado e devolvido como string
    assert "Command 'powershell' timed out" in msg

# --- Testes de Backup de Ficheiros (SYSVOL) ---

@patch("subprocess.run")
def test_backup_winrm_file_not_found(mock_sub, backup_mgr, mock_creds):
    """Verifica se o erro 'ERRO_FILE_NOT_FOUND' do script PS é tratado."""
    mock_sub.return_value = MagicMock(
        returncode=0, 
        stdout="ERRO_FILE_NOT_FOUND", 
        stderr=""
    )

    success, msg = backup_mgr.backup_winrm_file(
        "DC01", "Policies\\Groups.xml", "ID4", mock_creds
    )

    assert success is False
    assert "File not found" in msg

# --- Testes de Patch State ---

@patch("subprocess.run")
def test_save_patch_state_exception(mock_sub, backup_mgr, mock_creds):
    """Garante que exceções genéricas não crasham o controller."""
    mock_sub.side_effect = Exception("System Error")

    success, msg = backup_mgr.save_patch_state("DC01", "KB123", "Get-HotFix", mock_creds)

    assert success is False
    assert "System Error" in msg