import os
import datetime
from backend.utils.logger import setup_logger
from backend.remediation.backup_manager import BackupManager
from backend.utils.report_parser import get_finding_by_id 


from backend.remediation.acl_remediator import ACLRemediator
from backend.remediation.ad_object_remediator import ADObjectRemediator
from backend.remediation.patch_remediator import PatchRemediator
from backend.remediation.security_remediator import SecurityRemediator
from backend.remediation.system_remediator import SystemRemediator
from backend.remediation.uac_remediator import UACRemediator

from backend.config.config import ADMIN_USER, ADMIN_PASSWORD, DOMAIN_NAME

logger = setup_logger("RemediationController")

class RemediationController:
    def __init__(self):
        self.backup_mgr = BackupManager()
        self.base_creds = {
            'user': ADMIN_USER,
            'pwd': ADMIN_PASSWORD,
            'domain': DOMAIN_NAME
        }
        self._remediator_map = self._build_remediator_map()

    def _build_remediator_map(self):
        mapping = {}
        
        for v_type in ["DCSync Rights Detected", "Potential Kerberoasting", "Domain Root Control (Critical)"]:
            mapping[v_type] = ACLRemediator

        for v_type in [
            "AS-REP Roasting (No Pre-Auth)", "Passwords That Never Expire", "Reversible Encryption Enabled", 
            "Password Not Required", "Unconstrained Delegation", "Unconstrained Delegation (Users)", 
            "Only DES Encryption Permitted", "Constrained Delegation + Protocol Transition", 
            "Privileged Account Allowed for Delegation", "Inactive Users (>90 days)"
        ]:
            mapping[v_type] = UACRemediator

        for v_type in [
            "NTLMv1 Authentication Allowed", "Weak NTLMv2 Configuration", "Elevated MachineAccountQuota (MAQ)", 
            "Weak Domain Password Policy", "Account Lockout Disabled", "SMB Signing Not Required", 
            "Print Spooler Running on DC", "LDAP Anonymous Bind Allowed", "Null Session Allowed To List Users",
            "AD CS Hosted on DC"
        ]:
            mapping[v_type] = SystemRemediator

        for v_type in ["GPP Password Exposed", "Hardcoded Secrets in Script"]:
            mapping[v_type] = SecurityRemediator

        mapping["Missing Security Patch"] = PatchRemediator

        for v_type in [
            "Obsolete / Disabled Accounts", "Pre-Windows 2000 Compatible Access", 
            "Sensitive Info in Descriptions",
            "Privileged Account Not in Protected Users",
            "Resource-Based Constrained Delegation (RBCD)",
            "Constrained Delegation (Any Protocol)"
        ]:
            mapping[v_type] = ADObjectRemediator

        return mapping

    def remediate(self, finding_id: str, user_approved: bool = False):
        """
        Recebe apenas o ID do frontend. Procura, valida e executa.
        """
        logger.info(f"Order to remediate with following id: {finding_id}")

        if not user_approved:
            msg = f"Remediation failed on {finding_id} because the user did not aprove."
            logger.warning(msg)
            return False, msg

        finding_data = get_finding_by_id(finding_id)
        # Fallback: Tentar ler da base de dados se não estiver no scan ativo
        if not finding_data:
            try:
                from backend.repositories.vulnerability_repository import VulnerabilityRepository
                repo = VulnerabilityRepository()
                finding_data = repo.get_finding_by_id(finding_id)
            except Exception:
                pass

        if not finding_data:
            msg = f"Failed: Couldn't find {finding_id} on the reports."
            logger.error(msg)
            return False, msg

        vuln_type = finding_data.get('type')
        target_host = finding_data.get('detected_on')

        remediator_class = self._remediator_map.get(vuln_type)
        if not remediator_class:
            msg = f"Can't solve this vulnerability: {vuln_type}"
            logger.error(msg)
            return False, msg

        creds = self.base_creds.copy()
        creds['dc_fqdn'] = target_host

        try:
            remediator_instance = remediator_class(self.backup_mgr)
            logger.info(f" Running {remediator_class.__name__}.fix() on {target_host}...")
            
            success, output = remediator_instance.fix(target_host, finding_data, creds)
            
            if success:
                logger.info(f"Remediation completed successfully {output}")
                try:
                    from backend.repositories.vulnerability_repository import VulnerabilityRepository
                    repo = VulnerabilityRepository()
                    
                    resolved_at = datetime.datetime.now().isoformat()
                    backup_file = self._get_latest_backup_for_finding(finding_id)
                    backup_path = None
                    if backup_file:
                        backup_path = os.path.join(self.backup_mgr.backup_root, backup_file)
                        backup_path = os.path.relpath(backup_path, start=os.getcwd()) if os.path.isabs(backup_path) else backup_path
                    
                    repo.update_status(finding_id, "closed", backup_path=backup_path, resolved_at=resolved_at)
                    logger.info(f"Database status updated to 'closed' for finding {finding_id}")
                except Exception as db_err:
                    logger.error(f"Failed to update database status after successful remediation: {db_err}", exc_info=True)
            else:
                logger.error(f"Error during remediation: {output}")
                
            return success, output

        except Exception as e:
            logger.critical(f"Error in the remediation: {str(e)}", exc_info=True)
            return False, f"{str(e)}"

    def _get_latest_backup_for_finding(self, finding_id: str):
        """Procura o ficheiro de backup mais recente gerado para esta vulnerabilidade."""
        
        safe_id = str(finding_id).replace("\\", "_").replace("/", "_").replace(":", "")
        backups_dir = self.backup_mgr.backup_root
        
        if not os.path.exists(backups_dir):
            return None
            
        matching_files = [f for f in os.listdir(backups_dir) if f"_{safe_id}_" in f]
        if not matching_files:
            return None
            
        matching_files.sort(reverse=True)
        return matching_files[0]

    def rollback(self, finding_id: str):
        """Lê o finding_id e descobre o ficheiro de backup para remediar."""
        logger.info(f"Rollback order for: {finding_id}")
        
        finding_data = get_finding_by_id(finding_id)
        # Fallback: Tentar ler da base de dados
        if not finding_data:
            try:
                from backend.repositories.vulnerability_repository import VulnerabilityRepository
                repo = VulnerabilityRepository()
                finding_data = repo.get_finding_by_id(finding_id)
            except Exception:
                pass

        if not finding_data:
            return False, f"Failure: Report list does not contain the following ID:{finding_id}."
            
        # Tentar obter do backup_path da base de dados primeiro, senão procura em disco
        backup_file = None
        if finding_data and finding_data.get("backup_path"):
            backup_file = os.path.basename(finding_data["backup_path"])
            
        if not backup_file:
            backup_file = self._get_latest_backup_for_finding(finding_id)
            
        if not backup_file:
            return False, "Failure: No backup file found for this finding. Automatic Rollback not possible."
            
        vuln_type = finding_data.get('type')
        target_host = finding_data.get('detected_on')
        
        remediator_class = self._remediator_map.get(vuln_type)
        if not remediator_class:
            return False, f"Uknown vulnerability: {vuln_type}"
            
        creds = self.base_creds.copy()
        creds['dc_fqdn'] = target_host
        
        try:
            remediator_instance = remediator_class(self.backup_mgr)
            logger.info(f"Executing {remediator_class.__name__}.rollback() on {target_host}...")
            
            success, output = remediator_instance.rollback(target_host, backup_file, creds)
            if success:
                try:
                    from backend.repositories.vulnerability_repository import VulnerabilityRepository
                    repo = VulnerabilityRepository()
                    repo.update_status(finding_id, "open")
                    logger.info(f"Database status updated to 'open' after successful rollback for finding {finding_id}")
                except Exception as db_err:
                    logger.error(f"Failed to reset database status after successful rollback: {db_err}", exc_info=True)
            return success, output
            
        except Exception as e:
            logger.critical(f"Rollback error: {str(e)}", exc_info=True)
            return False, f"Rollback error: {str(e)}"
