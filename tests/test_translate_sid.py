import pytest
from unittest.mock import MagicMock, patch
from backend.utils.translate_sid import resolve_sid_to_name

# Constantes para os testes
BASE_DN = "dc=digitalskills,dc=local"
VALID_SID = "S-1-5-21-1234567890-1234567890-1234567890-500"

@pytest.fixture
def mock_ldap_connection():
    """Fixture que providencia uma ligação LDAP simulada."""
    return MagicMock()

def test_resolve_sid_invalid_inputs(mock_ldap_connection):
    """Testa o comportamento com inputs inválidos ou nulos."""
    # Ligação nula
    assert resolve_sid_to_name(None, BASE_DN, VALID_SID) == "Unknown Object"
    
    # SID vazio
    assert resolve_sid_to_name(mock_ldap_connection, BASE_DN, "") == "Unknown Object"
    assert resolve_sid_to_name(mock_ldap_connection, BASE_DN, None) == "Unknown Object"
    
    # SID com a string vazia simulada de alguns parsers
    assert resolve_sid_to_name(mock_ldap_connection, BASE_DN, "[]") == "Unknown Object"

def test_resolve_sid_non_sid_format(mock_ldap_connection):
    """Testa strings que não correspondem ao formato de um SID."""
    # Não começa por S-1-
    assert resolve_sid_to_name(mock_ldap_connection, BASE_DN, "Administrators") == "Administrators"
    assert resolve_sid_to_name(mock_ldap_connection, BASE_DN, "NT AUTHORITY\\SYSTEM") == "NT AUTHORITY\\SYSTEM"

def test_resolve_sid_success_samaccountname(mock_ldap_connection):
    """Testa a extração primária pelo sAMAccountName."""
    mock_entry = MagicMock()
    mock_entry.sAMAccountName = "hd_admin"
    mock_ldap_connection.entries = [mock_entry]
    
    result = resolve_sid_to_name(mock_ldap_connection, BASE_DN, VALID_SID)
    
    assert result == "hd_admin"
    mock_ldap_connection.search.assert_called_once_with(
        search_base=BASE_DN,
        search_filter=f"(objectSid={VALID_SID})",
        attributes=['sAMAccountName', 'cn', 'displayName']
    )

def test_resolve_sid_success_cn_fallback(mock_ldap_connection):
    """Testa o fallback para o 'cn' quando o sAMAccountName está ausente."""
    mock_entry = MagicMock()
    mock_entry.sAMAccountName = None
    mock_entry.cn = "Henrique Domingos"
    mock_ldap_connection.entries = [mock_entry]
    
    result = resolve_sid_to_name(mock_ldap_connection, BASE_DN, VALID_SID)
    assert result == "Henrique Domingos"

def test_resolve_sid_success_displayname_fallback(mock_ldap_connection):
    """Testa o fallback para o 'displayName' quando sAMAccountName e cn estão ausentes."""
    mock_entry = MagicMock()
    mock_entry.sAMAccountName = None
    mock_entry.cn = None
    mock_entry.displayName = "Henrique Domingos (Admin)"
    mock_ldap_connection.entries = [mock_entry]
    
    result = resolve_sid_to_name(mock_ldap_connection, BASE_DN, VALID_SID)
    assert result == "Henrique Domingos (Admin)"

def test_resolve_sid_success_no_attributes(mock_ldap_connection):
    """Testa o fallback final devolvendo o próprio SID se todos os atributos falharem."""
    mock_entry = MagicMock()
    mock_entry.sAMAccountName = None
    mock_entry.cn = None
    mock_entry.displayName = None
    mock_ldap_connection.entries = [mock_entry]
    
    result = resolve_sid_to_name(mock_ldap_connection, BASE_DN, VALID_SID)
    assert result == VALID_SID

def test_resolve_sid_no_entries_found(mock_ldap_connection):
    """Testa o comportamento quando o AD não devolve nenhum objeto para o SID."""
    mock_ldap_connection.entries = []
    
    result = resolve_sid_to_name(mock_ldap_connection, BASE_DN, VALID_SID)
    assert result == VALID_SID

@patch("backend.utils.translate_sid.logger")
def test_resolve_sid_exception_handling(mock_logger, mock_ldap_connection):
    """Testa o tratamento de exceções durante a pesquisa LDAP."""
    # Configurar o mock para forçar um erro na pesquisa
    mock_ldap_connection.search.side_effect = Exception("LDAP timeout simulated")
    
    result = resolve_sid_to_name(mock_ldap_connection, BASE_DN, VALID_SID)
    
    # Validações críticas de segurança:
    # 1. A aplicação não crashou (devolveu graceful degradation)
    assert result == VALID_SID
    # 2. O erro foi devidamente registado nos logs
    mock_logger.error.assert_called_once()
    assert "Failed to translate SID" in mock_logger.error.call_args[0][0]