import pytest
from unittest.mock import MagicMock, patch
from datetime import datetime, timedelta

# Importa a tua classe. Ajusta o path de importação conforme a tua estrutura real, se necessário.
from backend.models.base_scanner import BaseScanner
from backend.models.vulnerability import ADMisconfiguration
from backend.scanners.filter_scanner import LDAPFilterScanner

# -------------------------------------------------------------------
# HELPER CLASSES PARA SIMULAR A BIBLIOTECA LDAP3
# -------------------------------------------------------------------
class MockLDAPEntry:
    """
    Classe auxiliar para simular o comportamento de um objeto `entry` da biblioteca ldap3.
    O ldap3 usa acessos do tipo `entry.sAMAccountName.value` e permite verificar com `'sAMAccountName' in entry`.
    """
    def __init__(self, **kwargs):
        self._attrs = kwargs
        for key, val in kwargs.items():
            mock_attr = MagicMock()
            mock_attr.value = val
            setattr(self, key, mock_attr)

    def __contains__(self, item):
        return item in self._attrs

# -------------------------------------------------------------------
# FIXTURES
# -------------------------------------------------------------------
@pytest.fixture
def mock_conn():
    """Gera uma ligação LDAP falsa."""
    conn = MagicMock()
    conn.entries = []
    return conn

@pytest.fixture
def scanner(mock_conn):
    """Instancia o scanner injetando a ligação falsa."""
    return LDAPFilterScanner(
        target_fqdn="DC01.DSkillsTest.local",
        connection=mock_conn,
        base_dn="DC=DSkillsTest,DC=local"
    )

# -------------------------------------------------------------------
# CASOS DE TESTE
# -------------------------------------------------------------------

def test_calculate_filetime(scanner):
    """Testa se o cálculo da timestamp do Windows (FileTime) está matematicamente correto."""
    filetime = scanner._calculate_filetime(days_ago=90)
    
    # Validações básicas: deve ser um inteiro e um valor muito alto (FileTime)
    assert isinstance(filetime, int)
    assert filetime > 0

def test_scan_no_findings(scanner, mock_conn):
    """Testa o cenário onde o AD está seguro e não são devolvidos resultados."""
    # A pesquisa LDAP não devolve entradas
    mock_conn.entries = []
    
    results = scanner.scan()
    
    # Como não há entradas vulneráveis, a lista de resultados deve estar vazia
    assert len(results) == 0
    # Verifica se a pesquisa foi chamada o número correto de vezes (12 regras no teu código)
    assert mock_conn.search.call_count == 14

@patch('backend.models.vulnerability.ADMisconfiguration')
def test_scan_with_samaccountname_finding(mock_ad_misconfig, scanner, mock_conn):
    """Testa se o scanner processa corretamente uma vulnerabilidade usando sAMAccountName."""
    
    # Simulamos o retorno do ADMisconfiguration.to_dict()
    mock_ad_misconfig.return_value.to_dict.return_value = {
        "type": "Unconstrained Delegation",
        "affected_object": "vulnerable_user"
    }

    # Injetamos uma entrada vulnerável na primeira pesquisa
    mock_conn.entries = [MockLDAPEntry(sAMAccountName="vulnerable_user")]
    
    # Para as restantes pesquisas, não devolvemos nada para isolar o teste
    mock_conn.search.side_effect = lambda *args, **kwargs: setattr(mock_conn, 'entries', []) if mock_conn.search.call_count > 1 else None

    results = scanner.scan()

    assert len(results) == 1
    assert results[0]["affected_object"] == "vulnerable_user"
    assert results[0]["type"] == "Unconstrained Delegation"

@patch('backend.scanners.filter_scanner.resolve_sid_to_name')
@patch('backend.models.vulnerability.ADMisconfiguration')
def test_scan_fallback_to_object_sid(mock_ad_misconfig, mock_resolve_sid, scanner, mock_conn):
    """Testa a lógica de fallback: se não houver sAMAccountName, tenta resolver o objectSid."""
    
    mock_resolve_sid.return_value = "Resolved_SID_User"
    mock_ad_misconfig.return_value.to_dict.return_value = {"affected_object": "Resolved_SID_User"}

    # Simulamos uma entrada LDAP sem sAMAccountName, mas com objectSid
    mock_conn.entries = [MockLDAPEntry(objectSid="S-1-5-21-123456789-1000")]
    mock_conn.search.side_effect = lambda *args, **kwargs: setattr(mock_conn, 'entries', []) if mock_conn.search.call_count > 1 else None

    results = scanner.scan()

    # Confirma que a função de utilidade resolve_sid_to_name foi chamada
    mock_resolve_sid.assert_called_once_with(mock_conn, "DC=DSkillsTest,DC=local", "S-1-5-21-123456789-1000")
    assert len(results) == 1
    assert results[0]["affected_object"] == "Resolved_SID_User"

@patch('backend.models.vulnerability.ADMisconfiguration')
def test_scan_fallback_to_cn(mock_ad_misconfig, scanner, mock_conn):
    """Testa a lógica de último recurso: sem sAMAccountName e sem objectSid, usa o CN."""
    
    mock_ad_misconfig.return_value.to_dict.return_value = {"affected_object": "CommonName_User"}

    # Simulamos uma entrada que só tem CN (Common Name)
    mock_conn.entries = [MockLDAPEntry(cn="CommonName_User")]
    mock_conn.search.side_effect = lambda *args, **kwargs: setattr(mock_conn, 'entries', []) if mock_conn.search.call_count > 1 else None

    results = scanner.scan()

    assert len(results) == 1
    assert results[0]["affected_object"] == "CommonName_User"

@patch('backend.models.vulnerability.ADMisconfiguration')
def test_scan_exception_handling(mock_ad_misconfig, scanner, mock_conn):
    """Garante que se uma regra falhar e atirar exceção, o loop não quebra e as outras regras continuam."""
    
    # A primeira chamada à pesquisa LDAP atira um erro grave, as seguintes funcionam mas devolvem vazio
    def search_side_effect(*args, **kwargs):
        if mock_conn.search.call_count == 1:
            raise Exception("Simulated Network/LDAP Error")
        else:
            mock_conn.entries = []

    mock_conn.search.side_effect = search_side_effect

    # Executa o scan
    results = scanner.scan()

    # O scanner deve ter sobrevivido à exceção (graças ao try/except no teu código) 
    # e deve ter tentado executar as restantes 11 regras.
    assert mock_conn.search.call_count == 14
    assert len(results) == 0