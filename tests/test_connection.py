import pytest
from unittest.mock import MagicMock, patch
from backend.utils.connection import LDAPConnectionManager
from ldap3 import SASL, GSSAPI, NTLM, ALL

# -------------------------------------------------------------------
# FIXTURES
# -------------------------------------------------------------------

@pytest.fixture
def conn_mgr():
    """Instancia o gestor de conexões. Passamos 'ntlm' em minúsculas para testar a sanitização."""
    return LDAPConnectionManager(
        domain="DSkillsTest.local",
        username="admin",
        password="SecretPassword123",
        target_fqdn="DC01.DSkillsTest.local",
        auth_type="ntlm" 
    )

# -------------------------------------------------------------------
# TESTES DE INICIALIZAÇÃO E DISPATCHER
# -------------------------------------------------------------------

def test_init_capitalizes_auth_type(conn_mgr):
    """Garante que a flag de autenticação é sempre guardada em maiúsculas."""
    assert conn_mgr.auth_type == "NTLM"

def test_connect_dispatch_logic(conn_mgr):
    """Verifica se o router interno envia o fluxo para a função correta dependendo do auth_type."""
    
    # 1. Testar routing para NTLM
    with patch.object(conn_mgr, '_connect_ntlm', return_value="fake_ntlm_conn"):
        assert conn_mgr.connect() == "fake_ntlm_conn"

    # 2. Testar routing para KERBEROS
    conn_mgr.auth_type = "KERBEROS"
    with patch.object(conn_mgr, '_connect_kerberos', return_value="fake_kerb_conn"):
        assert conn_mgr.connect() == "fake_kerb_conn"

    # 3. Testar routing desconhecido (deve falhar graciosamente)
    conn_mgr.auth_type = "OAUTH"
    assert conn_mgr.connect() is None

# -------------------------------------------------------------------
# TESTES NTLM
# -------------------------------------------------------------------

@patch('backend.utils.connection.Server')
@patch('backend.utils.connection.Connection')
def test_connect_ntlm_success(mock_connection, mock_server, conn_mgr):
    """Testa um bind NTLM bem sucedido com os parâmetros corretos do ldap3."""
    mock_conn_instance = MagicMock()
    mock_connection.return_value = mock_conn_instance

    result = conn_mgr._connect_ntlm()

    assert result == mock_conn_instance
    # Verifica se instanciou o Server pedindo a info da DSE Root
    mock_server.assert_called_once_with("DC01.DSkillsTest.local", get_info=ALL)
    # Verifica se fez a chamada com as constantes NTLM corretas
    mock_connection.assert_called_once_with(
        mock_server.return_value, 
        user="admin", 
        password="SecretPassword123", 
        authentication=NTLM, 
        auto_bind=True
    )

def test_connect_ntlm_no_fqdn(conn_mgr):
    """Garante que rejeita a conexão NTLM se o FQDN do alvo estiver vazio."""
    conn_mgr.target_fqdn = ""
    assert conn_mgr._connect_ntlm() is None

@patch('backend.utils.connection.Server')
def test_connect_ntlm_exception(mock_server, conn_mgr):
    """Testa o tratamento de exceções (ex: DC desligado, porta fechada)."""
    mock_server.side_effect = Exception("Network timeout")
    assert conn_mgr._connect_ntlm() is None

# -------------------------------------------------------------------
# TESTES KERBEROS
# -------------------------------------------------------------------

@patch('backend.utils.connection.Server')
@patch('backend.utils.connection.Connection')
def test_connect_kerberos_success(mock_connection, mock_server, conn_mgr):
    """Testa um bind Kerberos bem sucedido com SASL e GSSAPI."""
    conn_mgr.auth_type = "KERBEROS"
    mock_conn_instance = MagicMock()
    mock_connection.return_value = mock_conn_instance

    result = conn_mgr._connect_kerberos()

    assert result == mock_conn_instance
    mock_connection.assert_called_once_with(
        mock_server.return_value, 
        user="admin", 
        password="SecretPassword123", 
        authentication=SASL, 
        sasl_mechanism=GSSAPI, 
        auto_bind=True
    )

def test_connect_kerberos_no_fqdn(conn_mgr):
    """Garante que rejeita a conexão Kerberos se o FQDN estiver vazio."""
    conn_mgr.auth_type = "KERBEROS"
    conn_mgr.target_fqdn = None
    assert conn_mgr._connect_kerberos() is None

@patch('backend.utils.connection.Server')
def test_connect_kerberos_exception(mock_server, conn_mgr):
    """Testa o tratamento de exceções para Kerberos (ex: Ticket expirado)."""
    mock_server.side_effect = Exception("KRB5_KDC_ERR_S_PRINCIPAL_UNKNOWN")
    conn_mgr.auth_type = "KERBEROS"
    assert conn_mgr._connect_kerberos() is None

# -------------------------------------------------------------------
# TESTES DE DESCONEXÃO
# -------------------------------------------------------------------

def test_disconnect_active_connection(conn_mgr):
    """Testa se a função desliga ('unbind') corretamente sessões ativas."""
    mock_conn = MagicMock()
    conn_mgr.conn = mock_conn
    
    conn_mgr.disconnect()
    
    mock_conn.unbind.assert_called_once()

def test_disconnect_no_connection(conn_mgr):
    """Garante que tentar desligar uma sessão que não existe não atira erros."""
    conn_mgr.conn = None
    # Apenas executamos; se não atirar exceção, o teste passa.
    conn_mgr.disconnect()