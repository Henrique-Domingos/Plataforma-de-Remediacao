import pytest
import json
import os
from unittest.mock import MagicMock, patch, mock_open

# Importamos as classes reais diretamente do controller para garantir identidade nos testes
from backend.controllers.scan_controller import (
    ScanController, PatchScanner, SysvolScanner, DomainPolicyScanner
)

# -------------------------------------------------------------------
# FIXTURE BASE
# -------------------------------------------------------------------

@pytest.fixture
def controller():
    """Instancia o controlador contornando variáveis de ambiente."""
    # Instanciamos o controller
    ctrl = ScanController()
    # Forçamos uma lista de DCs controlada para testes rápidos
    ctrl.discovered_dcs = ["DC-TEST-01.local", "DC-TEST-02.local"]
    ctrl.output_dir = "temp_results"
    ctrl.output_file = os.path.join("temp_results", "report.json")
    return ctrl

# -------------------------------------------------------------------
# TESTES DO DISPATCHER E PROTOCOLOS (O problema anterior resolvido)
# -------------------------------------------------------------------

def test_execute_scanner_winrm_branch(controller):
    """Testa se o fluxo WinRM é ativado corretamente para o PatchScanner."""
    # Em vez de mockar a classe, mockamos apenas o que ela faz internamente
    with patch.object(PatchScanner, '__init__', return_value=None), \
         patch.object(PatchScanner, 'scan', return_value=[{"finding": "winrm_ok"}]):
        
        # Passamos a classe REAL, o `if` vai funcionar perfeitamente
        results = controller._execute_scanner(PatchScanner, "DC-TEST-01.local", "Patch")
        assert results == [{"finding": "winrm_ok"}]

from backend.scanners.user_scanner import UserScanner

@patch('backend.controllers.scan_controller.LDAPConnectionManager')
def test_execute_scanner_ldap_branch(mock_ldap_mgr, controller):
    """Testa se o fluxo LDAP (com base_dn) é ativado para Scanners normais (ex: UserScanner)."""
    mock_conn = MagicMock()
    mock_ldap_mgr.return_value.connect.return_value = mock_conn
    
    with patch.object(UserScanner, '__init__', return_value=None), \
         patch.object(UserScanner, 'scan', return_value=[{"finding": "ldap_ok"}]):
        
        # UserScanner precisa de LDAP, logo vai entrar no bloco correto
        results = controller._execute_scanner(UserScanner, "DC-TEST-01.local", "UserTask")
        
        assert results == [{"finding": "ldap_ok"}]
        # Agora sim, o connect tem de ter sido chamado
        assert mock_ldap_mgr.return_value.connect.called

@patch('backend.controllers.scan_controller.LDAPConnectionManager')
def test_execute_scanner_ldap_failure(mock_ldap_mgr, controller):
    """Garante que falhas de autenticação não crasham o processo inteiro."""
    mock_ldap_mgr.return_value.connect.return_value = None # Simula falha de login
    
    results = controller._execute_scanner(SysvolScanner, "DC-TEST-01.local", "Sysvol")
    assert results == [] # Deve devolver lista vazia graciosamente

# -------------------------------------------------------------------
# TESTES DE RESILIÊNCIA E FAILOVER
# -------------------------------------------------------------------

def test_run_with_failover_success_first_try(controller):
    """Testa o caminho feliz: o primeiro DC responde à primeira."""
    with patch.object(controller, '_execute_scanner', return_value=[{"id": 1}]):
        name, results, dc = controller._run_with_failover(DomainPolicyScanner, "TaskA")
        assert dc == "DC-TEST-01.local"
        assert len(results) == 1

def test_run_with_failover_retry_logic(controller):
    """Garante que se o DC1 falhar, o scan salta para o DC2."""
    def side_effect(cls, target, name):
        if target == "DC-TEST-01.local":
            raise Exception("Timeout")
        return [{"id": 2}]

    with patch.object(controller, '_execute_scanner', side_effect=side_effect):
        name, results, dc = controller._run_with_failover(DomainPolicyScanner, "TaskB")
        assert dc == "DC-TEST-02.local" # Confirma o salto
        assert len(results) == 1

# -------------------------------------------------------------------
# TESTE DE LÓGICA DE NEGÓCIO (DEDUPLICAÇÃO)
# -------------------------------------------------------------------

def test_deduplicate_findings(controller):
    """Valida a consolidação de descobertas repetidas no mesmo objeto."""
    raw = [
        {"type": "Vuln", "affected_object": "Admin", "details": "Path A", "severity": "High"},
        {"type": "Vuln", "affected_object": "Admin", "details": "Path B", "severity": "High"},
        {"type": "Vuln", "affected_object": "User2", "details": "Path C", "severity": "Low"}
    ]
    
    clean_data = controller._deduplicate_findings(raw)
    
    assert len(clean_data) == 2 # 3 inputs, mas 2 foram fundidos
    
    # Valida se a evidência foi unida
    admin_vuln = next(v for v in clean_data if v['affected_object'] == 'Admin')
    assert "Path A | Path B" in admin_vuln['details']
    assert "inheritance" in admin_vuln['description']

# -------------------------------------------------------------------
# TESTE DA ORQUESTRAÇÃO PRINCIPAL (run_full_scan)
# -------------------------------------------------------------------

@patch.object(ScanController, '_save_report')
def test_run_full_scan_threading(mock_save, controller):
    """Testa a execução concorrente de todos os módulos lidando com Race Conditions."""
    
    # Simulamos que cada task (domain ou DC-specific) devolve resultados fictícios
    mock_result_domain = ("TaskDom", [{"type": "Vuln A", "id": "V-01", "severity": "High"}], "DC-TEST-01.local")
    mock_result_dc = ("TaskDC", [{"type": "Vuln B", "id": "V-02", "severity": "Critical"}], "DC-TEST-02.local")
    
    with patch.object(controller, '_run_with_failover', return_value=mock_result_domain), \
         patch.object(controller, '_execute_task_safe', return_value=mock_result_dc):
        
        controller.run_full_scan()
        
        # O ThreadPoolExecutor deve ter preenchido o report_data
        assert len(controller.report_data) > 0
        
        # Extraímos todos os IDs gerados pelas threads independentemente da ordem
        generated_ids = [finding.get('id', '') for finding in controller.report_data]
        
        # Validamos se a lógica de sufixo (linha 162/166 do teu código) funcionou para ambos os DCs
        assert any("DC-TEST-01" in vuln_id for vuln_id in generated_ids), "Sufixo do DC1 falhou."
        assert any("DC-TEST-02" in vuln_id for vuln_id in generated_ids), "Sufixo do DC2 falhou."
        
        # Valida se chamou o método de gravação no final da orquestração
        mock_save.assert_called_once()

# -------------------------------------------------------------------
# TESTES DE SAÍDA DE DADOS (JSON e SUMÁRIO)
# -------------------------------------------------------------------

def test_show_summary_no_crash(controller):
    """Garante que a impressão do sumário funciona sem erros matemáticos."""
    controller.report_data = [
        {"severity": "Critical"}, {"severity": "High"}, {"severity": "High"}
    ]
    # Se não atirar exceção, o teste passa. O output vai para o logger.
    controller._show_summary(start_time=0.0)

@patch('os.makedirs')
def test_save_report(mock_makedirs, controller):
    """Verifica a ordenação por severidade antes de gravar no JSON."""
    
    # Injetamos dados desordenados
    controller.report_data = [
        {"severity": "Low", "id": 1},
        {"severity": "Critical", "id": 2},
        {"severity": "High", "id": 3}
    ]
    
    m = mock_open()
    with patch('builtins.open', m), patch('json.dump'):
        controller._save_report()
        
        mock_makedirs.assert_called_once()
        
        # A magia do teu código: ele deve ter ordenado a lista original:
        # Critical (1) -> High (2) -> Medium (3) -> Low (4)
        assert controller.report_data[0]['severity'] == "Critical"
        assert controller.report_data[1]['severity'] == "High"
        assert controller.report_data[2]['severity'] == "Low"