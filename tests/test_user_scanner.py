import pytest
from unittest.mock import patch, MagicMock
from backend.scanners.user_scanner import UserScanner

@patch('backend.scanners.user_scanner.Server')
@patch('backend.scanners.user_scanner.Connection')
def test_user_scanner_critical_null_session(mock_connection_class, mock_server_class):
    """Testa o pior cenário: Anonymous Bind aceite E Enumeração permitida (CRITICAL)."""
    # 1. Mock para a ligação autenticada (Procura de Privilegiados)
    mock_auth_conn = MagicMock()
    mock_admin_entry = MagicMock()
    mock_admin_entry.sAMAccountName = "Administrator"
    mock_auth_conn.entries = [mock_admin_entry]

    # 2. Mock para a ligação Anónima
    mock_anon_conn = MagicMock()
    mock_anon_conn.bind.return_value = True  # Simula "Anonymous Bind ALLOWED"
    
    mock_user_entry = MagicMock()
    # Simula 2 utilizadores extraídos anonimamente
    mock_anon_conn.entries = [mock_user_entry, mock_user_entry] 
    
    mock_connection_class.return_value = mock_anon_conn

    # 3. Executar Scanner
    scanner = UserScanner("DC01", mock_auth_conn, "DC=test,DC=local")
    results = scanner.scan()

    # 4. Validações (Deve encontrar 1 Null Session Crítica + 1 Privileged Account)
    assert len(results) == 2, "Deveria encontrar as duas vulnerabilidades"
    
    vuln_types = [r['type'] for r in results]
    assert "Null Session Allowed To List Users" in vuln_types
    assert "Privileged Accounts Audit (adminCount=1)" in vuln_types

@patch('backend.scanners.user_scanner.Server')
@patch('backend.scanners.user_scanner.Connection')
def test_user_scanner_anon_bind_safe(mock_connection_class, mock_server_class):
    """Testa um ambiente seguro: Bind Anónimo recusado."""
    mock_auth_conn = MagicMock()
    mock_auth_conn.entries = [] # Sem admins

    mock_anon_conn = MagicMock()
    mock_anon_conn.bind.return_value = False  # Simula "Bind REFUSED"
    
    mock_connection_class.return_value = mock_anon_conn

    scanner = UserScanner("DC01", mock_auth_conn, "DC=test,DC=local")
    results = scanner.scan()

    assert len(results) == 0, "Se o bind falhar e não houver admins, devolve lista vazia."