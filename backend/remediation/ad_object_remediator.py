import json
import os
from ms_active_directory import ADDomain
from backend.models.base_remediator import BaseRemediator
from backend.utils.logger import setup_logger

logger = setup_logger("ADObjectRemediator")

class ADObjectRemediator(BaseRemediator):
    def fix(self, target, finding_data, creds):
        """
        O 'target' aqui representa o FQDN do DC (para WinRM e LDAP Binds).
        O 'account_name' é a identidade LDAP afetada.
        """
        vuln_type = finding_data.get('type')
        finding_id = finding_data.get('id')
        account_name = finding_data.get('affected_object') 
        
        logger.info(f"Fixing {vuln_type} on {account_name} in ({target})")

        if vuln_type == "Obsolete / Disabled Accounts":
            return self.delete_object(account_name, finding_id, creds)
        elif vuln_type == "Pre-Windows 2000 Compatible Access":
            return self.remove_from_group(account_name, finding_id, creds)
        elif vuln_type == "Sensitive Info in Description":
            return self.clear_attribute(account_name, 'description', finding_id, creds)
        elif vuln_type == "Privileged Account Not in Protected Users":
            return self.add_to_protected_users(account_name, finding_id, creds)

        return False, f"Uknown vulnerability: {vuln_type}"


    def delete_object(self, account_name, finding_id, creds):
        try:
            self.backup_mgr.backup_ad_object(account_name, finding_id, creds)
            session = self._get_session(creds)
            success = session.remove_user(account_name) or session.remove_computer(account_name)
            return (True, f"Successfully deleted {account_name}.") if success else (False, "Insuficient permissions.")
        except Exception as e:
            return False, f"Error deleting: {str(e)}"

    def remove_from_group(self, account_name, finding_id, creds):
        try:
            self.backup_mgr.backup_ad_object(account_name, finding_id, creds)
            session = self._get_session(creds)
            group_dn = self._get_pre2000_dn(creds.get('domain'))
            success = session.remove_member_from_group(group_dn, account_name)
            return (True, "User removed from Builtin group.") if success else (False, "Error removing from group.")
        except Exception as e:
            return False, str(e)

    def clear_attribute(self, account_name, attr, finding_id, creds):
        try:
            self.backup_mgr.backup_ad_object(account_name, finding_id, creds)
            session = self._get_session(creds)
            success = session.overwrite_attribute_for_user(account_name, attr, '')
            return (True, f"{attr} cleared on {account_name}.") if success else (False, "Error writing atributte.")
        except Exception as e:
            return False, str(e)
    
    def add_to_protected_users(self, account_name, finding_id, creds):
        try:
            self.backup_mgr.backup_ad_object(account_name, finding_id, creds)
            session = self._get_session(creds)
            group_dn = self._get_protected_users_dn(creds.get('domain'))
            
            success = session.add_member_to_group(group_dn, account_name)
            
            if success:
                self.logger.info(f"Hardening applied: {account_name} added to Protected Users.")
                return True, "Successfully added to Protected Users."
            else:
                return False, "Failed to add to Protected Users. Check permissions and group membership."
        except Exception as e:
            self.logger.error(f"Error ading to protected users: {str(e)}")
            return False, f"LDAP error: {str(e)}"

    

    def rollback(self, target, backup_file, creds):
        """O Rollback extrai a identidade alvo diretamente do JSON e executa no target DC."""
        logger.info(f"Rollback using {backup_file} on {target}")
        
        path = os.path.join(self.backup_mgr.backup_root, backup_file)
        if not os.path.exists(path):
             return False, "Backup file not found."

        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
                
            account_name = data.get('sAMAccountName', data.get('cn'))
            if not account_name:
                return False, "Backup file does not contain the correct (sAMAccountName/cn)."

            if "DELETE" in backup_file.upper() or "OBSOLETE" in backup_file.upper():
                return self._restore_via_recycle_bin(account_name, target, creds)

            return self._restore_via_ldap(account_name, data, backup_file, creds)
            
        except Exception as e:
            return False, f"Error reading backup file: {str(e)}"

    def _restore_via_recycle_bin(self, account_name, dc_host, creds):
        ps_cmd = f"Get-ADObject -Filter 'sAMAccountName -eq \"{account_name}\"' -IncludeDeletedObjects | Restore-ADObject"
        logger.warning(f"Critical Rollback: Using Recycle Bin to {account_name} on {dc_host}")
        
        success, output = self._execute_ps_remotely(dc_host, ps_cmd, creds)
        return (True, f"{account_name} returned to original state.") if success else (False, f"Error returning: {output}")

    def _restore_via_ldap(self, account_name, data, backup_file, creds):
        try:
            session = self._get_session(creds)
            
            if "PRE2000" in backup_file.upper():
                group_dn = self._get_pre2000_dn(creds.get('domain'))
                session.add_member_to_group(group_dn, account_name)
                return True, f"{account_name} added to Pre-2000 group."

            if "PRIVILEGED" in backup_file.upper() or "PROTECTED" in backup_file.upper():
                group_dn = self._get_protected_users_dn(creds.get('domain'))
                session.remove_member_from_group(group_dn, account_name)
                return True, f"{account_name} removed from Protected Users."

            if 'description' in data:
                old_desc = data.get('description', '')
                session.overwrite_attribute_for_user(account_name, 'description', old_desc)
                return True, f"{account_name} description returned to original."

            return False, "No specific rollback action found for this backup file."

        except Exception as e:
            self.logger.error(f"Rollback failure on {account_name}: {str(e)}")
            return False, f"Follback failure: {str(e)}"

    def _get_session(self, creds):
        domain = ADDomain(creds.get('domain'))
        user = creds.get('user')
        upn = f"{user}@{creds.get('domain')}" if "@" not in user else user
        return domain.create_session_as_user(upn, creds.get('pwd'))

    def _get_pre2000_dn(self, domain_name):
        base_dn = ",".join(["DC=" + part for part in domain_name.split('.')])
        return f"CN=Pre-Windows 2000 Compatible Access,CN=Builtin,{base_dn}"
        
    def _get_protected_users_dn(self, domain_name):
        base_dn = ",".join(["DC=" + part for part in domain_name.split('.')])
        return f"CN=Protected Users,CN=Users,{base_dn}"