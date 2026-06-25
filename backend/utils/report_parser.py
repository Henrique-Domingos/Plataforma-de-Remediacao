import json
import os
from backend.utils.logger import setup_logger
from backend.repositories.vulnerability_repository import VulnerabilityRepository

logger = setup_logger("ReportParser")

def get_finding_by_id(finding_id: str, report_path: str = None) -> dict:
    """
    Procura e devolve o dicionário completo de uma vulnerabilidade com base no seu ID.
    Lê primariamente da base de dados SQLite, com fallback para o ficheiro JSON.
    """
    # 1. Tentar ler da base de dados SQLite se report_path não for fornecido
    if report_path is None:
        try:
            repo = VulnerabilityRepository()
            finding = repo.get_finding_by_id(finding_id)
            if finding:
                logger.debug(f"Success (SQLite): Found {finding_id}")
                return finding
        except Exception as e:
            logger.error(f"Error querying SQLite in get_finding_by_id: {e}")

    # 2. Fallback para leitura do ficheiro JSON
    if report_path is None:
        report_path = os.path.join("results", "outputs", "misconfigurations_report.json")

    if not os.path.exists(report_path):
        logger.error(f"Report not found: {report_path}")
        return None
    
    try:
        with open(report_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            
        # Pesquisa linear pelo ID
        for item in data:
            if item.get('id') == finding_id:
                logger.debug(f"Success (JSON Fallback): Found {finding_id}")
                return item
                
        logger.warning(f"Misconfiguration with following ID: {finding_id} not found.")
        return None
        
    except Exception as e:
        logger.error(f"Error with JSON: {e}")
        return None