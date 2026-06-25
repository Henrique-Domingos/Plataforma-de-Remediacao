import pytest
import json
from unittest.mock import MagicMock, patch, mock_open
from backend.remediation.system_remediator import SystemRemediator

# -------------------------------------------------------------------
# FIXTURES
# -------------------------------------------------------------------

@pytest.fixture
def remediator():
    """Instancia o SystemRemediator injetando o BackupManager falso."""
    mock_backup = MagicMock()
    mock_backup.backup_root = "mock_backups"
    # Simulamos sucesso no backup da configuração WinRM
    mock_backup.backup_winrm_config.return_value = (True, "fake_backup.json")
    return SystemRemediator(mock_backup)

@pytest.fixture
def mock_creds():
    return {"user": "admin", "pwd": "123", "domain": "DSkillsTest.local", "dc_fqdn": "DC01"}

# -------------------------------------------------------------------
# TESTES DO MÉTODO FIX()
# -------------------------------------------------------------------

def test_fix_backup_failure(remediator, mock_creds):
    """Garante que a remediação é abortada se a segurança (backup) falhar."""
    remediator.backup_mgr.backup_winrm_config.return_value = (False, "Timeout")
    finding = {"type": "Print Spooler Running on DC", "id": "123"}
    
    success, msg = remediator.fix("DC01", finding, mock_creds)
    
    assert success is False
    assert "Backup Failure" in msg

def test_fix_unknown_vulnerability(remediator, mock_creds):
    """Verifica se aborta adequadamente perante uma vulnerabilidade desconhecida."""
    finding = {"type": "Alien Protocol Enabled", "id": "999"}
    success, msg = remediator.fix("DC01", finding, mock_creds)
    assert success is False
    assert "Uknown misconfiguration" in msg

@pytest.mark.parametrize("vuln_type, expected_cmd_snippet", [
    ("NTLMv1 Authentication Allowed", "LmCompatibilityLevel' -Value 3"),
    ("Weak NTLMv2 Configuration", "LmCompatibilityLevel' -Value 5"),
    ("Elevated MachineAccountQuota (MAQ)", "'ms-DS-MachineAccountQuota' = 0"),
    ("Weak Domain Password Policy", "MinPasswordLength 14"),
    ("Account Lockout Disabled", "LockoutThreshold 5"),
    ("SMB Signing Not Required", "requiresecuritysignature"),
    ("Print Spooler Running on DC", "Stop-Service -Name Spooler"),
    ("LDAP Anonymous Bind Allowed", "LdapEnforceChannelBinding' -Value 2")
])
def test_fix_success_commands(remediator, mock_creds, vuln_type, expected_cmd_snippet):
    """Varre todos os branches de if/elif garantindo que o cmdlet PowerShell gerado está correto."""
    finding = {"type": vuln_type, "id": "VULN-01"}
    
    # Mockamos a execução remota de PowerShell para retornar SUCESSO
    with patch.object(remediator, '_execute_ps_remotely', return_value=(True, "Success")) as mock_ps:
        success, msg = remediator.fix("DC01", finding, mock_creds)
        
        assert success is True
        assert "fixed successfully" in msg
        # Verifica se o script gerado contém o pedaço de comando esperado
        assert expected_cmd_snippet in mock_ps.call_args[0][1]

def test_fix_powershell_execution_failure(remediator, mock_creds):
    """Testa quando o PowerShell falha no destino (ex: Acesso Negado)."""
    finding = {"type": "Print Spooler Running on DC", "id": "123"}
    
    with patch.object(remediator, '_execute_ps_remotely', return_value=(False, "Access Denied")):
        success, msg = remediator.fix("DC01", finding, mock_creds)
        
        assert success is False
        assert "PowerShell Error: Access Denied" in msg

# -------------------------------------------------------------------
# TESTES DO MÉTODO ROLLBACK()
# -------------------------------------------------------------------

@pytest.mark.parametrize("old_state, backup_file, expected_cmd_snippet", [
    # 1. NTLM / LmCompatibilityLevel (Valor definido)
    ({"LmCompatibilityLevel": 2}, "backup.json", "-Value 2"),
    # 2. NTLM / LmCompatibilityLevel (Não estava definido antes)
    ({"LmCompatibilityLevel": "NotSet"}, "backup.json", "Remove-ItemProperty"),
    # 3. MAQ (Quota)
    ({"ms-DS-MachineAccountQuota": 10}, "backup.json", "MachineAccountQuota' = 10"),
    # 4. Spooler (Verifica o Status na string do ficheiro)
    ({"Status": "Running"}, "backup_Spooler.json", "Start-Service -Name Spooler"),
    # 5. LDAP Binding (NotSet)
    ({"LdapEnforceChannelBinding": "NotSet"}, "backup.json", "Remove-ItemProperty"),
    # 6. Domain Policy
    ({"MinPasswordLength": 7, "LockoutThreshold": 0}, "backup.json", "-MinPasswordLength 7")
])
def test_rollback_success_scenarios(remediator, mock_creds, old_state, backup_file, expected_cmd_snippet):
    """Varre todas as condições do Rollback para garantir os scripts de PowerShell gerados."""
    
    m = mock_open(read_data=json.dumps(old_state))
    with patch('builtins.open', m), \
         patch.object(remediator, '_execute_ps_remotely', return_value=(True, "Done")) as mock_ps:
        
        success, msg = remediator.rollback("DC01", backup_file, mock_creds)
        
        assert success is True
        assert "Rollback completed" in msg
        # Verifica se o script de rollback tem os dados corretos que vieram do JSON
        assert expected_cmd_snippet in mock_ps.call_args[0][1]

def test_rollback_insufficient_data(remediator, mock_creds):
    """Garante que falha graciosamente se o JSON for válido, mas não tiver as chaves conhecidas."""
    m = mock_open(read_data=json.dumps({"UselessKey": "Nothing"}))
    with patch('builtins.open', m):
        success, msg = remediator.rollback("DC01", "backup.json", mock_creds)
        assert success is False
        assert "not sufficient" in msg

def test_rollback_read_error(remediator, mock_creds):
    """Testa tratamento de erro se o ficheiro não existir ou JSON for corrupto."""
    with patch('builtins.open', side_effect=Exception("File not found")):
        success, msg = remediator.rollback("DC01", "ghost.json", mock_creds)
        assert success is False
        assert "File not found" in msg