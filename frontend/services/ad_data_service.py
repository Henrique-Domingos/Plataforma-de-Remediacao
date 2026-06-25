import os
import json
import time
import pandas as pd
import streamlit as st
from collections import deque
from backend.repositories.vulnerability_repository import VulnerabilityRepository

class ADDataService:
    
    @staticmethod
    def get_scan_results(report_path: str = "results/outputs/misconfigurations_report.json") -> pd.DataFrame:
        """Carrega os resultados do scan com cache e prazo de validade (TTL)."""
        # 1. Tentar ler da base de dados SQLite se for o caminho padrão
        normalized_path = os.path.normpath(report_path)
        default_normalized = os.path.normpath("results/outputs/misconfigurations_report.json")
        if normalized_path == default_normalized:
            try:
                repo = VulnerabilityRepository()
                findings = repo.get_all_findings()
                if findings:
                    return pd.DataFrame(findings)
            except Exception as e:
                # Silencioso, prossegue para o fallback em JSON
                pass

        # 2. Fallback para ficheiro JSON
        if not os.path.exists(report_path):
            return pd.DataFrame()
        
        
        for attempt in range(3):
            try:
                with open(report_path, 'r', encoding='utf-8') as f:
                    data = json.load(f)
                    return pd.DataFrame(data) if data else pd.DataFrame()
            except json.JSONDecodeError:
                time.sleep(0.5) # Espera meio segundo e tenta de novo
                
        # Se falhar as 3 vezes, devolve vazio em vez de estoirar a aplicação
        return pd.DataFrame()

    @staticmethod
    def update_finding_status(finding_id: str, status: str, backup_path: str = None, resolved_at: str = None) -> bool:
        """Atualiza o estado (status), backup e resolved_at na base de dados SQLite."""
        try:
            repo = VulnerabilityRepository()
            success = repo.update_status(finding_id, status, backup_path, resolved_at)
            return success
        except Exception:
            return False

    @staticmethod
    def get_system_logs(log_path: str = "results/logs/ad_audit.log", lines: int = 100) -> str:
        """Lê apenas o fim do ficheiro usando deque. Consumo de RAM próximo de zero."""
        if not os.path.exists(log_path):
            return "Log file not initialized yet."
        
        try:
            with open(log_path, 'r', encoding='utf-8') as f:
                return "".join(deque(f, maxlen=lines))
        except Exception as e:
            return f"Error reading logs: {e}"
            
    @staticmethod
    def clear_cache():
        """Deve ser chamado sempre que um novo scan terminar ou o estado for alterado."""
        pass

    @staticmethod
    def get_report_raw():
        """Lê o conteúdo bruto do ficheiro JSON para download."""
        report_path = os.path.join("results", "outputs", "misconfigurations_report.json")
        if os.path.exists(report_path):
            try:
                with open(report_path, 'r', encoding='utf-8') as f:
                    return f.read()
            except Exception:
                return None
        return None
