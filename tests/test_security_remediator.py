import pytest
import os
from unittest.mock import MagicMock, patch, mock_open
from backend.remediation.security_remediator import SecurityRemediator

# Dados de teste genéricos
TARGET = "192.168.50.10"
CREDS = {"user": "ds_admin", "pwd": "SuperSecret!", "domain": "digitalskills.local"}
FINDING_DATA = {
    "id": "GPP-001",
    "affected_object": "digitalskills.local/Policies/Groups.xml"
}

@pytest.fixture
def remediator():
    """Inicializa o remediador com o backup_mgr isolado para testes."""
    # Fazer bypass à inicialização da classe base, se necessário
    with patch('backend.models.base_remediator.BaseRemediator.__init__', return_value=None):
        rem = SecurityRemediator()
        rem.backup_mgr = MagicMock()
        rem.backup_mgr.backup_root = "C:\\mock\\backup\\dir"
        return rem

# --- TESTES DO FLUXO DE REMEDIAÇÃO (fix) ---

@patch.object(SecurityRemediator, '_execute_ps_remotely')
def test_fix_success_with_laps(mock_exec, remediator):
    """Testa uma remediação bem-sucedida onde o LAPS está presente no DC."""
    # Configurar o backup para devolver sucesso
    remediator.backup_mgr.backup_winrm_file.return_value = (True, "Backup OK")
    
    # O mock_exec é chamado duas vezes no fix:
    # 1º Teste do LAPS (devolve True na stdout)
    # 2º Remoção do Ficheiro (devolve True)
    mock_exec.side_effect = [(True, "True"), (True, "")]

    success, message = remediator.fix(TARGET, FINDING_DATA, CREDS)

    assert success is True
    assert "LAPS OK" in message
    remediator.backup_mgr.backup_winrm_file.assert_called_once()
    assert mock_exec.call_count == 2

@patch.object(SecurityRemediator, '_execute_ps_remotely')
def test_fix_success_without_laps(mock_exec, remediator):
    """Testa remediação com aviso de LAPS ausente."""
    remediator.backup_mgr.backup_winrm_file.return_value = (True, "Backup OK")
    
    # 1º Teste LAPS devolve False; 2º Comando (Remoção) devolve True
    mock_exec.side_effect = [(True, "False"), (True, "")]

    success, message = remediator.fix(TARGET, FINDING_DATA, CREDS)

    assert success is True
    assert "WARNING: LAPS MISSING" in message

@patch.object(SecurityRemediator, '_execute_ps_remotely')
def test_fix_backup_failure_aborts(mock_exec, remediator):
    """Garante a regra de ouro: Se o backup falha, a remediação aborta (Fail-Safe)."""
    # Forçar falha no backup
    remediator.backup_mgr.backup_winrm_file.return_value = (False, "Permission Denied")

    success, message = remediator.fix(TARGET, FINDING_DATA, CREDS)

    assert success is False
    assert "Backup Failed" in message
    # Valida que nenhum comando PowerShell foi enviado para o target
    mock_exec.assert_not_called()

@patch.object(SecurityRemediator, '_execute_ps_remotely')
def test_fix_deletion_failure(mock_exec, remediator):
    """Testa quando o comando Remove-Item falha no servidor de destino."""
    remediator.backup_mgr.backup_winrm_file.return_value = (True, "Backup OK")
    
    # LAPS teste OK; Comando Remoção Falha
    mock_exec.side_effect = [(True, "True"), (False, "Access is denied")]

    success, message = remediator.fix(TARGET, FINDING_DATA, CREDS)

    assert success is False
    assert "Failure while removing: Access is denied" in message

# --- TESTES DO FLUXO DE ROLLBACK ---

@patch('os.path.exists', return_value=False)
def test_rollback_backup_not_found(mock_exists, remediator):
    """Testa o cenário onde o ficheiro de backup não existe localmente."""
    success, message = remediator.rollback(TARGET, "missing_backup.bak", CREDS)
    assert success is False
    assert "Backup not found" in message

@patch('os.path.exists', return_value=True)
@patch('builtins.open', new_callable=mock_open, read_data=b"fake_binary_data")
@patch.object(SecurityRemediator, '_execute_ps_remotely')
def test_rollback_success(mock_exec, mock_file, mock_exists, remediator):
    """Valida o restauro base64 com sucesso."""
    mock_exec.return_value = (True, "File written successfully")

    success, message = remediator.rollback(TARGET, "Policies_Groups.xml", CREDS)

    assert success is True
    assert "ROLLBACK COMPLETED" in message
    mock_file.assert_called_once()
    mock_exec.assert_called_once()
    
    # Garantir que a injeção base64 faz parte do comando remoto
    ps_command_sent = mock_exec.call_args[0][1]
    assert "[System.Convert]::FromBase64String" in ps_command_sent

@patch('os.path.exists', return_value=True)
def test_rollback_exception_handling(mock_exists, remediator):
    """Testa a robustez do rollback caso ocorra um erro de I/O local."""
    # Forçar um erro ao tentar abrir o ficheiro
    with patch('builtins.open', side_effect=PermissionError("File locked")):
        success, message = remediator.rollback(TARGET, "locked_file.bak", CREDS)
        
    assert success is False
    assert "File locked" in message

# --- TESTES DE FUNÇÕES DE SUPORTE (Helpers) ---

def test_translate_path(remediator):
    """Testa a tradução do caminho raw para o caminho físico do SYSVOL."""
    raw = "digitalskills.local/Policies/folder/file.xml"
    translated = remediator._translate_path(raw, "digitalskills.local")
    assert translated == "C:\\Windows\\SYSVOL\\domain\\Policies\\folder\\file.xml"

def test_extract_path_from_backup_name(remediator):
    """Testa o parsing do nome do ficheiro de backup para inferir a pasta original."""
    filename = "WINRM_Registry_Policies_Some_Path.xml_ID"
    extracted = remediator._extract_path_from_backup_name(filename)
    assert extracted == "Policies\\Some\\Path.xml"

# --- TESTES DO EXECUTOR WINRM (_execute_ps_remotely) ---

@patch('backend.remediation.security_remediator.subprocess.run')
def test_execute_ps_remotely_success(mock_subprocess, remediator):
    """Testa se o encapsulamento PowerShell gere bem um código de retorno 0."""
    mock_result = MagicMock()
    mock_result.returncode = 0
    mock_result.stdout = "Command Executed"
    mock_subprocess.return_value = mock_result

    success, output = remediator._execute_ps_remotely(TARGET, "Get-Process", CREDS)

    assert success is True
    assert output == "Command Executed"
    mock_subprocess.assert_called_once()

@patch('backend.remediation.security_remediator.subprocess.run')
def test_execute_ps_remotely_failure(mock_subprocess, remediator):
    """Testa a gestão do stderr quando o comando falha remotamente."""
    mock_result = MagicMock()
    mock_result.returncode = 1
    mock_result.stderr = "Remote Exception Occurred"
    mock_subprocess.return_value = mock_result

    success, output = remediator._execute_ps_remotely(TARGET, "Get-FakeProcess", CREDS)

    assert success is False
    assert output == "Remote Exception Occurred"

@patch('backend.remediation.security_remediator.subprocess.run')
def test_execute_ps_remotely_timeout(mock_subprocess, remediator):
    """Garante que timeouts ou exceções no subprocesso não crasham a aplicação central."""
    mock_subprocess.side_effect = Exception("Subprocess Timeout")

    success, output = remediator._execute_ps_remotely(TARGET, "Sleep 100", CREDS)

    assert success is False
    assert output == "Subprocess Timeout"