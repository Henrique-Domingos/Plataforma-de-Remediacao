import json
import os
from backend.models.base_remediator import BaseRemediator
from backend.utils.logger import setup_logger

logger = setup_logger("SystemRemediator")

class SystemRemediator(BaseRemediator):
    def fix(self, target, finding_data, creds):
        """
        Remedia configurações de sistema via WinRM.
        Políticas efetivas de Domínio (Password/Lockout) via Cmdlets.
        """
        finding_id = finding_data.get('id')
        vuln_type = finding_data.get('type')
        
        logger.info(f"Remediating ({vuln_type}) on {target}")

        category_map = {
            "NTLM": "Registry_NTLM",
            "SMB": "Registry_SMB",
            "MAQ": "AD_Domain_Quota",
            "Spooler": "Service_Spooler",
            "LDAP": "Registry_LDAP",
            "Session": "Registry_LDAP",
            "Password": "Domain_Policy",  
            "Lockout": "Domain_Policy"
        }
        
        backup_category = next((v for k, v in category_map.items() if k in vuln_type), "System_Config")
        
        success_bk, bk_path = self.backup_mgr.backup_winrm_config(target, backup_category, finding_id, creds)
        if not success_bk:
            return False, f"Backup Failure({bk_path})"

        # 2. LÓGICA DE COMANDOS (PowerShell)
        ps_cmd = None
        
        if vuln_type == "NTLMv1 Authentication Allowed":
            ps_cmd = "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'LmCompatibilityLevel' -Value 3"
            
        elif vuln_type == "Weak NTLMv2 Configuration":
            ps_cmd = "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'LmCompatibilityLevel' -Value 5"
            
        elif vuln_type == "Elevated MachineAccountQuota (MAQ)":
            # Usar o parâmetro -Replace para o atributo ms-DS-MachineAccountQuota
            ps_cmd = "Set-ADDomain -Identity (Get-ADDomain).DistinguishedName -Replace @{'ms-DS-MachineAccountQuota' = 0}"

        
        elif vuln_type == "Weak Domain Password Policy":
            ps_cmd = "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DistinguishedName -MinPasswordLength 14"
            
        elif vuln_type == "Account Lockout Disabled":
            ps_cmd = "Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DistinguishedName -LockoutThreshold 5 -LockoutObservationWindow (New-TimeSpan -Minutes 15) -LockoutDuration (New-TimeSpan -Minutes 15)"
        
        elif vuln_type == "AD CS Hosted on DC":
            logger.warning(f"Manual intervention required for AD CS on {target}.")
            return True, "Manual Action Required: Removing a Certificate Authority automatically is highly destructive. Please migrate the CA role to a dedicated Tier 1 server manually."
            
        else:
            static_commands = {
                "SMB Signing Not Required": "Set-ItemProperty -Path 'HKLM:\\System\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name 'requiresecuritysignature' -Value 1",
                "Print Spooler Running on DC": "Stop-Service -Name Spooler; Set-Service -Name Spooler -StartupType Disabled",
                "LDAP Anonymous Bind Allowed": "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' -Name 'LdapEnforceChannelBinding' -Value 2",
                "Null Session Allowed To List Users": "Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' -Name 'LdapEnforceChannelBinding' -Value 2"
            }
            ps_cmd = static_commands.get(vuln_type)

        if not ps_cmd:
            return False, f"Uknown misconfiguration: {vuln_type}"

        success, output = self._execute_ps_remotely(target, ps_cmd, creds)

        if success:
            logger.info(f"Sucess: {vuln_type} fixed on {target}")
            return True, f"{vuln_type} fixed successfully."
        
        logger.error(f"WinRM error on {target}: {output}")
        return False, f"PowerShell Error: {output}"

    def rollback(self, target, backup_file, creds):
        """
        Reaplica o estado original lendo o backup JSON.
        """
        logger.info(f"Rollback on {target} using {backup_file}")
        backup_path = os.path.join(self.backup_mgr.backup_root, backup_file)

        try:
            with open(backup_path, 'r', encoding='utf-8') as f:
                old_state = json.load(f)

            rollback_cmd = ""
            
            # 1. Bloco de Registry (NTLM e SMB) - Processa todas as chaves no JSON
            if "LmCompatibilityLevel" in old_state or "RequireSecuritySignature" in old_state:
                cmds = []
                
                if "LmCompatibilityLevel" in old_state:
                    val = old_state.get('LmCompatibilityLevel')
                    if val == "NotSet":
                        cmds.append("$path='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa'; if (Get-ItemProperty -Path $path -Name 'LmCompatibilityLevel' -ErrorAction SilentlyContinue) { Remove-ItemProperty -Path $path -Name 'LmCompatibilityLevel' -Force }")
                    else:
                        cmds.append(f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa' -Name 'LmCompatibilityLevel' -Value {val}")
                
                if "RequireSecuritySignature" in old_state:
                    val = old_state.get('RequireSecuritySignature')
                    if val == "NotSet":
                        cmds.append("$path='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters'; if (Get-ItemProperty -Path $path -Name 'requiresecuritysignature' -ErrorAction SilentlyContinue) { Remove-ItemProperty -Path $path -Name 'requiresecuritysignature' -Force }")
                    else:
                        cmds.append(f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name 'requiresecuritysignature' -Value {val}")

                if "NtlmMinServerSec" in old_state:
                    val = old_state.get('NtlmMinServerSec')
                    if val == "NotSet":
                        cmds.append("$path='HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0'; if (Get-ItemProperty -Path $path -Name 'NtlmMinServerSec' -ErrorAction SilentlyContinue) { Remove-ItemProperty -Path $path -Name 'NtlmMinServerSec' -Force }")
                    else:
                        cmds.append(f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0' -Name 'NtlmMinServerSec' -Value {val}")

                rollback_cmd = "; ".join(cmds)
            
            # 2. Rollback de MAQ
            elif "ms-DS-MachineAccountQuota" in old_state:
                old_val = old_state.get("ms-DS-MachineAccountQuota")
                rollback_cmd = f"Set-ADDomain -Identity (Get-ADDomain).DistinguishedName -Replace @{{'ms-DS-MachineAccountQuota' = {old_val}}}"

            # 3. Rollback de Spooler
            elif "Status" in old_state and "Spooler" in backup_file:
                old_status = old_state.get("Status")
                old_start_type = old_state.get("StartType", "Automatic")
                
                rollback_cmd = f"Set-Service -Name Spooler -StartupType {old_start_type}"
                if old_status == "Running":
                    rollback_cmd += "; Start-Service -Name Spooler"
            
            # 4. Rollback de LDAP (Channel Binding)
            elif "LdapEnforceChannelBinding" in old_state:
                 old_val = old_state.get("LdapEnforceChannelBinding")
                 if old_val == "NotSet":
                     rollback_cmd = "$path='HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters'; if (Get-ItemProperty -Path $path -Name 'LdapEnforceChannelBinding' -ErrorAction SilentlyContinue) { Remove-ItemProperty -Path $path -Name 'LdapEnforceChannelBinding' -Force }"
                 else:
                     rollback_cmd = f"Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\NTDS\\Parameters' -Name 'LdapEnforceChannelBinding' -Value {old_val}"
            
            # 5. Domain Policy (Password / Lockout)
            elif "MinPasswordLength" in old_state or "LockoutThreshold" in old_state:
                min_len = old_state.get("MinPasswordLength", 7)
                thresh = old_state.get("LockoutThreshold", 0)
                dur_mins = old_state.get("LockoutDurationMins", 0)
                obs_mins = old_state.get("LockoutObservationWindowMins", 0)
                
                rollback_cmd = (
                    f"Set-ADDefaultDomainPasswordPolicy -Identity (Get-ADDomain).DistinguishedName "
                    f"-MinPasswordLength {min_len} -LockoutThreshold {thresh} "
                    f"-LockoutDuration (New-TimeSpan -Minutes {dur_mins}) "
                    f"-LockoutObservationWindow (New-TimeSpan -Minutes {obs_mins})"
                )

            if not rollback_cmd:
                return False, "Backup file is not sufficient to restore."

            # Executa o comando final
            success, output = self._execute_ps_remotely(target, rollback_cmd, creds)
            return (True, "Rollback completed") if success else (False, output)

        except Exception as e:
            logger.error(f"ERROR rollback: {e}")
            return False, str(e)