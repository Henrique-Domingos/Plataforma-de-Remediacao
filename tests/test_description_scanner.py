import pytest
from unittest.mock import MagicMock
from backend.scanners.description_scanner import DescriptionScanner

def test_description_scanner_finds_leaked_passwords():
    # 1. Simular a ligação LDAP
    mock_conn = MagicMock()
    
    # 2. Criar duas contas simuladas usando __str__.return_value
    # Conta 1: Vulnerável
    vuln_entry = MagicMock()
    vuln_entry.sAMAccountName.__str__.return_value = "svc_backup"
    vuln_entry.description.__str__.return_value = "Servico de backup. Password=Admin123!"
    
    # Conta 2: Segura
    safe_entry = MagicMock()
    safe_entry.sAMAccountName.__str__.return_value = "hdomingos"
    safe_entry.description.__str__.return_value = "Administrador do sistema PTRAD."

    # Injetar as contas
    mock_conn.entries = [vuln_entry, safe_entry]
    
    # 3. Executar o scanner
    scanner = DescriptionScanner("DC01", mock_conn, "DC=DSkillsTest,DC=local")
    results = scanner.scan()
    
    # 4. Validações
    assert len(results) >= 1, "Deveria ter encontrado a conta com a password na descrição."
    
    results_str = str([r.to_dict() if hasattr(r, 'to_dict') else r for r in results])
    assert "svc_backup" in results_str, "A conta svc_backup deveria estar marcada como vulnerável."