import json
import os
from ms_active_directory import ADDomain
from backend.models.base_remediator import BaseRemediator
from backend.utils.logger import setup_logger

logger = setup_logger("UACRemediator")

class UACRemediator(BaseRemediator):
    def fix(self, target, finding_data, creds):
        """Gere alterações de bits no UAC. 'target' é o FQDN do DC."""
        vuln_type = finding_data.get('type')
        finding_id = finding_data.get('id')
        account_name = finding_data.get('affected_object') 

        uac_map = {
            "AS-REP Roasting (No Pre-Auth)": (4194304, 'disable'),
            "Passwords That Never Expire": (65536, 'disable'),
            "Reversible Encryption Enabled": (128, 'disable'),
            "Password Not Required": (32, 'disable'),
            "Unconstrained Delegation": (524288, 'disable'),
            "Unconstrained Delegation (Users)": (524288, 'disable'),
            "Only DES Encryption Permitted": (2097152, 'disable'),
            "Constrained Delegation + Protocol Transition": (16777216, 'disable'),
            "Privileged Account Allowed for Delegation": (1048576, 'enable'),
            "Inactive Users (>90 days)": (2, 'enable')
        }

        if vuln_type not in uac_map:
            return False, f"Uknown misconfiguration {vuln_type}"

        bit, action = uac_map[vuln_type]

        try:
            self.backup_mgr.backup_ad_object(account_name, finding_id, creds)
            
            session = self._get_session(creds)
            ad_obj, is_comp = self._find_object(session, account_name)
            
            if not ad_obj: 
                return False, f" {account_name} not found."
                
            current_uac = int(ad_obj.get('userAccountControl')[0] if isinstance(ad_obj.get('userAccountControl'), list) else ad_obj.get('userAccountControl'))
            
            new_uac = current_uac | bit if action == 'enable' else current_uac & ~bit
            
            if current_uac == new_uac: 
                return True, f"{account_name} already satisfies."

            success = session.overwrite_attribute_for_computer(account_name, 'userAccountControl', str(new_uac)) if is_comp \
                      else session.overwrite_attribute_for_user(account_name, 'userAccountControl', str(new_uac))

            if success:
                logger.info(f"SUCESS: UAC {account_name} changed from {current_uac} to {new_uac}")
                return True, f"UAC changed to {new_uac} on {account_name}"
            return False, "DC refused the connection."

        except Exception as e:
            logger.error(f"Error {str(e)}")
            return False, str(e)

    def rollback(self, target, backup_file, creds):
        """Restaura o valor numérico do UAC extraindo a identidade do backup."""
        logger.info(f"Rollback using backup file: {backup_file}")
        
        backup_path = os.path.join(self.backup_mgr.backup_root, backup_file)
        if not os.path.exists(backup_path):
            return False, f"Backup file not found: {backup_file}"

        try:
            with open(backup_path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
            old_uac = data.get('userAccountControl')
            account_name = data.get('sAMAccountName') or data.get('cn')
            
            if not account_name or old_uac is None:
                return False, "Backup file is not completed. Impossible to restore."

            
            old_uac = str(old_uac).strip("[']")
            
            logger.info(f"Fix {account_name} to UAC {old_uac}...")
            
            session = self._get_session(creds)
            _, is_comp = self._find_object(session, account_name)
            
            success = session.overwrite_attribute_for_computer(account_name, 'userAccountControl', str(old_uac)) if is_comp \
                      else session.overwrite_attribute_for_user(account_name, 'userAccountControl', str(old_uac))
            
            if success:
                logger.info(f"Rollback success: {account_name} returned to UAC {old_uac}")
                return True, f"Rollback was successfull: {account_name} returned to UAC {old_uac}"
            
            return False, "LDAP failed rewriting atributes."

        except Exception as e:
            logger.error(f"ERROR ROLLBACK: {str(e)}")
            return False, str(e)

    def _get_session(self, creds):
        domain = ADDomain(creds.get('domain'))
        user = creds.get('user')
        upn = f"{user}@{creds.get('domain')}" if "@" not in user else user
        return domain.create_session_as_user(upn, creds.get('pwd'))

    def _find_object(self, session, target):
        """Helper para descobrir se o alvo é User ou Computer."""
        if target.endswith('$'):
            obj = session.find_computer_by_sam_name(target, ['userAccountControl'])
            return obj, True
            
        obj = session.find_user_by_sam_name(target, ['userAccountControl'])
        if obj: return obj, False
        
        obj = session.find_computer_by_sam_name(f"{target}$", ['userAccountControl'])
        return obj, True