import json
import os
import concurrent.futures
import time
from collections import Counter

from backend.utils.connection import LDAPConnectionManager
from backend.utils.logger import setup_logger

# Importação dos Scanners
from backend.scanners.domain_policy_scanner import DomainPolicyScanner
from backend.scanners.user_scanner import UserScanner
from backend.scanners.description_scanner import DescriptionScanner
from backend.scanners.smb_signing_scanner import SMBSigningScanner
from backend.scanners.sysvol_scanner import SysvolScanner
from backend.scanners.filter_scanner import LDAPFilterScanner
from backend.scanners.patch_scanner import PatchScanner
from backend.scanners.services_scanner import AdvancedInfraScanner
from backend.scanners.acl_scanner import ACLScanner
from backend.scanners.ntlm_printspooler_scanner import WinRMSecurityScanner

from backend.config.config import (
    DOMAIN_NAME, UPN_USER, NETBIOS_USER, NORMAL_PASSWORD, 
    BASE_DN, AUTH_METHOD, ADMIN_USER, ADMIN_PASSWORD,
    ALL_DCS_FQDN, DC1_FQDN
)

from backend.utils.alerter import email_critical_alerts

from backend.repositories.vulnerability_repository import VulnerabilityRepository

logger = setup_logger("ScanController")

class ScanController:
    def __init__(self):
        self.report_data = []
        self.discovered_dcs = ALL_DCS_FQDN if ALL_DCS_FQDN else [DC1_FQDN]
        self.output_dir = os.path.join("results", "outputs")
        self.output_file = os.path.join(self.output_dir, "misconfigurations_report.json")
        self.db_repo = VulnerabilityRepository()
        logger.debug(f"ScanController initialized with {len(self.discovered_dcs)} DCs.")

    def _execute_scanner(self, scanner_class, target, name):
        """Dispatcher interno para protocolos LDAP, WinRM ou SMB."""
        target_user = UPN_USER if AUTH_METHOD == "KERBEROS" else NETBIOS_USER

        try:
            if scanner_class in [PatchScanner, WinRMSecurityScanner]:
                scanner = scanner_class(target, ADMIN_USER, ADMIN_PASSWORD)
                return scanner.scan()

            if scanner_class not in [SysvolScanner, SMBSigningScanner]:
                ldap_mgr = LDAPConnectionManager(DOMAIN_NAME, target_user, NORMAL_PASSWORD, target, AUTH_METHOD)
                conn = ldap_mgr.connect()
                if conn:
                    try:
                        scanner = scanner_class(target, conn, BASE_DN)
                        results = scanner.scan()
                        ldap_mgr.disconnect()
                        return results
                    except Exception as e:
                        ldap_mgr.disconnect()
                        raise e
                else:
                    logger.error(f"LDAP Authentication failed for target {target}")
                    return []

            scanner = scanner_class(target, BASE_DN)
            return scanner.scan()
        except Exception as e:
            logger.error(f"Error during {name} on {target}: {e}")
            return []

    def _run_with_failover(self, scanner_class, name):
        """Retorna (nome, resultados, dc_que_respondeu)"""
        for dc in self.discovered_dcs:
            try:
                logger.debug(f"Attempting domain task '{name}' on {dc}")
                results = self._execute_scanner(scanner_class, dc, name)
                if results is not None:
                    return name, results, dc
            except Exception as e:
                logger.warning(f"Domain Task '{name}' failed on {dc}: {e}. Trying next...")
        return name, [], "None"

    def _execute_task_safe(self, scanner_class, target, name):
        """Retorna (nome, resultados, target)"""
        results = self._execute_scanner(scanner_class, target, name)
        return name, results if results else [], target

    def _deduplicate_findings(self, raw_findings):
        """Consolida vulnerabilidades herdadas/repetidas para o mesmo objeto."""
        dedup_dict = {}
        for vuln in raw_findings:
            
            # Lógica Especial para Patches: Separar por Servidor + KB
            if vuln.get('type') == "Missing Security Patch":
                kb_number = vuln.get('kb_id', vuln.get('description', 'Unknown_KB'))
                unique_key = f"{vuln.get('type')}_{vuln.get('affected_object')}_{kb_number}"
            else:
                # Lógica Padrão (ACLs/GPOs): Agrupar por Tipo + Objeto Alvo
                unique_key = f"{vuln.get('type')}_{vuln.get('affected_object')}"
            
            if unique_key not in dedup_dict:
                vuln['target_count'] = 1
                vuln['impacted_targets'] = [str(vuln.get('details', ''))]
                dedup_dict[unique_key] = vuln
            else:
                dedup_dict[unique_key]['target_count'] += 1
                detail_str = str(vuln.get('details', ''))
                if detail_str not in dedup_dict[unique_key]['impacted_targets']:
                    dedup_dict[unique_key]['impacted_targets'].append(detail_str)
                    
        for key, vuln in dedup_dict.items():
            if vuln.get('target_count', 1) > 1:
                vuln['description'] = f"{vuln.get('description', '')} (Affects {vuln['target_count']} objects via inheritance/multiple ACEs)"
                vuln['details'] = " | ".join(vuln['impacted_targets'])
                
            vuln.pop('target_count', None)
            vuln.pop('impacted_targets', None)
            
        return list(dedup_dict.values())

    def run_full_scan(self):
        start_time = time.perf_counter()
        logger.info(f"Scan started. Target DCs: {', '.join(self.discovered_dcs)}. Authentication: {AUTH_METHOD}")
        
        domain_tasks = {
            UserScanner: "Users and Anonymous Bindings",
            LDAPFilterScanner: "Critical LDAP Filters (UAC/Delegation)",
            DescriptionScanner: "Sensitive Info in Descriptions",
            DomainPolicyScanner: "Password and Lockout Policies",
            SysvolScanner: "SYSVOL GPP and Scripts Mining",
            ACLScanner: "Domain Root ACL Analysis (DCSync)"
        }

        dc_tasks = {
            PatchScanner: "Security Patches Audit",
            WinRMSecurityScanner: "Print Spooler and NTLMv1 Audit",
            SMBSigningScanner: "SMB Signing Requirements",
            AdvancedInfraScanner: "Advanced Infra (AD CS/LAPS)"
        }

        all_futures = []
        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
            for cls, name in domain_tasks.items():
                all_futures.append(executor.submit(self._run_with_failover, cls, name))

            for dc in self.discovered_dcs:
                for cls, name in dc_tasks.items():
                    full_name = f"{name} ({dc})"
                    all_futures.append(executor.submit(self._execute_task_safe, cls, dc, full_name))

            for future in concurrent.futures.as_completed(all_futures):
                name, data, target_dc = future.result()
                if data:
                    host_short = target_dc.split('.')[0]
                    
                    for finding in data:
                        try:
                            finding.detected_on = target_dc
                        
                            if hasattr(finding, 'id') and host_short not in finding.id:
                                finding.id = f"{finding.id}-{host_short}"

                            self.report_data.append(finding.to_dict())
                        except AttributeError:
                            finding['detected_on'] = target_dc
                            if 'id' in finding and host_short not in finding['id']:
                                finding['id'] = f"{finding['id']}-{host_short}"
                                
                            self.report_data.append(finding)

                    logger.info(f"Task '{name}' finished on {target_dc}. Found {len(data)} issues.")

        
        self.report_data = self._deduplicate_findings(self.report_data)
        
        critical_vulns = [v for v in self.report_data if v.get('severity') == "Critical"]
        if critical_vulns:
            logger.info(f"Critical misconfigurations detected: {len(critical_vulns)}. Sending alert email...")
            email_critical_alerts(critical_vulns)

        self._show_summary(start_time)
        self._save_report()

    def _show_summary(self, start_time):
        total_vulns = len(self.report_data)
        duration = time.perf_counter() - start_time
        counts = Counter(item.get('severity', 'Info') for item in self.report_data)
        logger.info(f"Scan completed. Total misconfigurations: {total_vulns}")
        if total_vulns > 0:
            order = ["Critical", "High", "Medium", "Low", "Info"]
            sev_line = " | ".join([f"{s}: {counts[s]}" for s in order if counts[s] > 0])
            logger.info(f"Severity Breakdown: {sev_line}")
        logger.info(f"Duration: {duration:.2f} seconds")

    def _save_report(self):
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            sev_map = {"Critical": 1, "High": 2, "Medium": 3, "Low": 4, "Info": 5}
            self.report_data.sort(key=lambda x: sev_map.get(x.get('severity', 'Info'), 99))
            
            # Guardar na base de dados SQLite
            try:
                self.db_repo.save_findings(self.report_data)
            except Exception as dbe:
                logger.error(f"Failed to save findings to SQLite: {dbe}")

            with open(self.output_file, "w", encoding="utf-8") as f:
                json.dump(self.report_data, f, indent=4, ensure_ascii=False)
            logger.info(f"Report saved: {self.output_file}")
        except Exception as e:
            logger.error(f"Failed to save report: {e}")