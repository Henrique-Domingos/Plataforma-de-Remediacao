import pytest
from unittest.mock import MagicMock, patch
from backend.scanners.acl_scanner import ACLScanner

BASE_DN = "DC=digitalskills,DC=local"
TARGET_FQDN = "dc01.digitalskills.local"

@pytest.fixture
def mock_conn():
    """Simula a ligação LDAP do ldap3."""
    return MagicMock()

@pytest.fixture
def scanner(mock_conn):
    """Inicializa o scanner para uso nos testes."""
    return ACLScanner(TARGET_FQDN, mock_conn, BASE_DN)

def create_mock_ace(sid_string, type_name="ACCESS_ALLOWED_OBJECT_ACE", mask_value=0):
    """Helper para criar a estrutura de dicionário complexa que o Impacket devolve."""
    mock_sid = MagicMock()
    mock_sid.formatCanonical.return_value = sid_string
    
    return {
        'TypeName': type_name,
        'Ace': {
            'Sid': mock_sid,
            'Mask': {'Mask': mask_value}
        }
    }

def setup_mock_security_descriptor(mock_sr_class, aces_list):
    """Configura o mock do SR_SECURITY_DESCRIPTOR para devolver uma lista de ACEs."""
    mock_sd_instance = MagicMock()
    # Simula o comportamento do dicionário: sd['Dacl']['Data']
    mock_dict = {'Dacl': {'Data': aces_list}}
    mock_sd_instance.__getitem__.side_effect = lambda key: mock_dict.get(key)
    mock_sr_class.return_value = mock_sd_instance
    return mock_sd_instance

# --- TESTES DO FLUXO PRINCIPAL (scan) ---

@patch('backend.scanners.acl_scanner.SR_SECURITY_DESCRIPTOR')
def test_scan_no_targets(mock_sr, scanner):
    """Testa quando o AD não devolve objetos ou falha a pesquisa."""
    with patch.object(scanner, '_get_security_descriptors', return_value=[]):
        results = scanner.scan()
    assert len(results) == 0

@patch('backend.scanners.acl_scanner.SR_SECURITY_DESCRIPTOR')
def test_scan_missing_dacl(mock_sr, scanner):
    """Testa objetos que vêm sem DACL (ex: descritor vazio)."""
    # Devolve uma lista com um objeto alvo
    with patch.object(scanner, '_get_security_descriptors', return_value=[(BASE_DN, b'raw')]):
        mock_sd_instance = MagicMock()
        # Simula sd['Dacl'] a devolver None
        mock_sd_instance.__getitem__.side_effect = lambda key: None 
        mock_sr.return_value = mock_sd_instance
        
        results = scanner.scan()
        assert len(results) == 0

@patch('backend.scanners.acl_scanner.ADSecurityHelper')
@patch('backend.scanners.acl_scanner.SR_SECURITY_DESCRIPTOR')
def test_scan_ignores_privileged_sids(mock_sr, mock_helper, scanner):
    """Garante que SIDs como Domain Admins ou SYSTEM são ignorados (não geram falsos positivos)."""
    ace = create_mock_ace("S-1-5-18") # Local System
    setup_mock_security_descriptor(mock_sr, [ace])
    
    mock_helper.is_privileged_sid.return_value = True
    
    with patch.object(scanner, '_get_security_descriptors', return_value=[(BASE_DN, b'raw')]):
        results = scanner.scan()
    
    assert len(results) == 0
    mock_helper.is_privileged_sid.assert_called_once_with("S-1-5-18")

@patch('backend.scanners.acl_scanner.ADConstants')
@patch('backend.scanners.acl_scanner.ADSecurityHelper')
@patch('backend.scanners.acl_scanner.SR_SECURITY_DESCRIPTOR')
def test_scan_detects_dcsync(mock_sr, mock_helper, mock_constants, scanner):
    """Testa a identificação correta do extended right de DCSync."""
    ace = create_mock_ace("S-1-5-21-VulnUser")
    setup_mock_security_descriptor(mock_sr, [ace])
    
    mock_helper.is_privileged_sid.return_value = False
    mock_helper.get_ace_guid.return_value = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2" # GUID DCSync falso para teste
    mock_constants.DCSYNC_GUIDS = ["1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"]
    mock_helper.has_critical_control_mask.return_value = False
    mock_helper.resolve_sid_to_name.return_value = "VulnUser"
    
    with patch.object(scanner, '_get_security_descriptors', return_value=[(BASE_DN, b'raw')]):
        results = scanner.scan()
    
    assert len(results) == 1
    assert results[0]['type'] == "DCSync Rights Detected"
    assert results[0]['severity'] == "Critical"
    assert "VulnUser" in results[0]['affected_object']

@patch('backend.scanners.acl_scanner.ADSecurityHelper')
@patch('backend.scanners.acl_scanner.SR_SECURITY_DESCRIPTOR')
def test_scan_detects_kerberoasting(mock_sr, mock_helper, scanner):
    """Testa a vulnerabilidade de permissão de escrita no SPN (Kerberoasting offline)."""
    ace = create_mock_ace("S-1-5-21-Hacker", mask_value=0x20) # 0x20 é ADS_RIGHT_DS_WRITE_PROP
    setup_mock_security_descriptor(mock_sr, [ace])
    
    mock_helper.is_privileged_sid.return_value = False
    mock_helper.get_ace_guid.return_value = scanner.SPN_WRITE_GUID
    mock_helper.has_critical_control_mask.return_value = False
    mock_helper.resolve_sid_to_name.return_value = "HackerUser"
    
    with patch.object(scanner, '_get_security_descriptors', return_value=[("CN=Target,OU=IT", b'raw')]):
        results = scanner.scan()
    
    assert len(results) == 1
    assert results[0]['type'] == "Kerberoasting Potential (SPN Write)"
    assert results[0]['severity'] == "High"

@patch('backend.scanners.acl_scanner.ADSecurityHelper')
@patch('backend.scanners.acl_scanner.SR_SECURITY_DESCRIPTOR')
def test_scan_detects_critical_control_root_vs_ou(mock_sr, mock_helper, scanner):
    """Garante que a severidade muda se o controlo é na Raiz (Critical) ou numa OU (High)."""
    ace = create_mock_ace("S-1-5-21-BadGuy", mask_value=0xf01ff) # Mask de Full Control
    setup_mock_security_descriptor(mock_sr, [ace])
    
    mock_helper.is_privileged_sid.return_value = False
    mock_helper.get_ace_guid.return_value = None
    mock_helper.has_critical_control_mask.return_value = True
    mock_helper.resolve_sid_to_name.return_value = "BadGuy"
    
    # Simula dois objetos retornados: A Raiz do Domínio e uma OU
    targets = [
        (BASE_DN, b'raw1'),
        ("OU=Servers," + BASE_DN, b'raw2')
    ]
    
    with patch.object(scanner, '_get_security_descriptors', return_value=targets):
        results = scanner.scan()
    
    assert len(results) == 2
    
    # O resultado 0 deve ser o do Domain Root
    assert results[0]['type'] == "Domain Root Control (Critical)"
    assert results[0]['severity'] == "Critical"
    
    # O resultado 1 deve ser o da OU
    assert results[1]['type'] == "OU Control (High Risk)"
    assert results[1]['severity'] == "High"

# --- TESTES DA PESQUISA LDAP (_get_security_descriptors) ---

def test_get_security_descriptors_success(scanner, mock_conn):
    """Valida a extração bem-sucedida de atributos através da pesquisa LDAP."""
    mock_entry = MagicMock()
    mock_entry.distinguishedName.value = "OU=IT," + BASE_DN
    # Simula a presença do atributo no objeto retornado
    mock_entry.__contains__.side_effect = lambda attr: attr == 'nTSecurityDescriptor'
    mock_entry.nTSecurityDescriptor.raw_values = [b'fake_binary_data']
    
    mock_conn.entries = [mock_entry]
    
    targets = scanner._get_security_descriptors()
    
    assert len(targets) == 1
    assert targets[0][0] == "OU=IT," + BASE_DN
    assert targets[0][1] == b'fake_binary_data'
    
    # Verifica se os controlos estritos do LDAP foram aplicados
    mock_conn.search.assert_called_once()
    kwargs = mock_conn.search.call_args[1]
    assert kwargs['controls'] == scanner.controls
    assert '(objectClass=organizationalUnit)' in kwargs['search_filter']

@patch("backend.scanners.acl_scanner.logger")
def test_get_security_descriptors_exception(mock_logger, scanner, mock_conn):
    """Garante que erros na ligação LDAP (timeout, WinRM isolado) são tratados graciosamente."""
    mock_conn.search.side_effect = Exception("LDAP Server Offline")
    
    targets = scanner._get_security_descriptors()
    
    assert targets == []
    mock_logger.error.assert_called_once()
    assert "Failure in deep ACL search" in mock_logger.error.call_args[0][0]